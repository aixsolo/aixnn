import { secureEndpoint } from "./secureEndpoint";
import { useSyncExternalStore } from "react";
import { invoke } from "@tauri-apps/api/core";
import { authorizeTool, type ConnectAuthMode } from "./ToolAuthorization";
import type { ConnectionStage } from "./connectionProgress";
import { magicDnsHost } from "./sshEndpoint";

export type AiPresetId = "orca" | "mcp" | "ollama" | "openai" | "custom";
export type AiProtocol = "ws" | "wss" | "http" | "https";
export type AiNodeRole = "remote" | "local";

export type AiPreset = {
  id: AiPresetId;
  zh: string;
  en: string;
  protocol: AiProtocol;
  defaultPort: number;
  defaultPath: string;
  labelPrefix: string;
};

export const AI_PRESETS: readonly AiPreset[] = [
  { id: "orca", zh: "Orca (WS)", en: "Orca (WS)", protocol: "ws", defaultPort: 8765, defaultPath: "/ws", labelPrefix: "ai-orca" },
  { id: "mcp", zh: "MCP 扩展", en: "MCP extension", protocol: "http", defaultPort: 3000, defaultPath: "/mcp", labelPrefix: "ai-mcp" },
  { id: "ollama", zh: "Ollama", en: "Ollama", protocol: "http", defaultPort: 11434, defaultPath: "", labelPrefix: "ai-ollama" },
  { id: "openai", zh: "OpenAI 兼容", en: "OpenAI compatible", protocol: "http", defaultPort: 8000, defaultPath: "/v1", labelPrefix: "ai-openai" },
  { id: "custom", zh: "自定义 AI", en: "Custom AI", protocol: "ws", defaultPort: 8080, defaultPath: "", labelPrefix: "ai-custom" },
] as const;

export function getAiPreset(id: AiPresetId): AiPreset {
  return AI_PRESETS.find(item => item.id === id) ?? AI_PRESETS[0];
}

export type AiNetworkNode = {
  id: string;
  name: string;
  preset: AiPresetId;
  protocol: AiProtocol;
  deviceId: string;
  deviceName: string;
  role: AiNodeRole;
  remotePort: number;
  path: string;
  destinationLabel?: string;
  serverHost?: string | null;
  lanIps: string[];
  virtualIp?: string | null;
  createdAt: string;
};

export type AiTunnelRuntime = {
  nodeId: string;
  ctunId: string;
  forwardId: string;
  localPort: number;
  destinationLabel: string;
  state: "listening";
};

export type AiNodeLinks = {
  localTunnelUrl: string | null;
  magicDnsUrl: string | null;
  lanUrls: string[];
  virtualLanUrl: string | null;
  primaryLocalLink: string;
};

type ForwardHandle = { id: string; local_port: number };

const STORAGE_PREFIX = "aixnn-ai-network:v1:";
const listeners = new Set<() => void>();

let currentScope = "local";
let nodesState: AiNetworkNode[] = [];
let tunnelsState = new Map<string, AiTunnelRuntime>();
let snapshotCache: { nodes: AiNetworkNode[]; tunnels: Record<string, AiTunnelRuntime> } = {
  nodes: [],
  tunnels: {},
};
let pollTimer: ReturnType<typeof setInterval> | null = null;
let pollInFlight = false;
let initialized = false;

function storageArea(): Storage | null {
  try {
    return typeof localStorage !== "undefined" ? localStorage : null;
  } catch {
    return null;
  }
}

function storageKey(scope: string): string {
  return `${STORAGE_PREFIX}${scope || "local"}`;
}

function validNode(raw: unknown): raw is AiNetworkNode {
  if (!raw || typeof raw !== "object") return false;
  const item = raw as Partial<AiNetworkNode>;
  return (
    typeof item.id === "string" &&
    item.id.length > 0 &&
    typeof item.name === "string" &&
    typeof item.deviceId === "string" &&
    item.deviceId.length > 0 &&
    typeof item.remotePort === "number" &&
    Number.isInteger(item.remotePort) &&
    item.remotePort >= 1 &&
    item.remotePort <= 65535 &&
    (item.protocol === "ws" || item.protocol === "wss" || item.protocol === "http" || item.protocol === "https") &&
    (item.role === "local" || item.role === "remote")
  );
}

function readPersistedNodes(scope: string): AiNetworkNode[] {
  const storage = storageArea();
  if (!storage) return [];
  try {
    const raw = storage.getItem(storageKey(scope));
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(validNode).map(item => ({
      ...item,
      path: normalizeAiPath(item.path ?? ""),
      lanIps: Array.isArray(item.lanIps) ? item.lanIps.filter((ip): ip is string => typeof ip === "string") : [],
      deviceName: typeof item.deviceName === "string" ? item.deviceName : item.deviceId,
      createdAt: typeof item.createdAt === "string" ? item.createdAt : new Date().toISOString(),
    }));
  } catch {
    return [];
  }
}

function writePersistedNodes(scope: string, nodes: AiNetworkNode[]) {
  const storage = storageArea();
  if (!storage) return;
  try {
    storage.setItem(storageKey(scope), JSON.stringify(nodes));
  } catch {
    // Ignore quota or restricted storage errors.
  }
}

function rebuildSnapshot() {
  const tunnels: Record<string, AiTunnelRuntime> = {};
  for (const [key, value] of tunnelsState.entries()) {
    tunnels[key] = value;
  }
  snapshotCache = { nodes: [...nodesState], tunnels };
}

function notify() {
  rebuildSnapshot();
  syncPollTimer();
  for (const listener of listeners) {
    listener();
  }
}

function ensureInitialized() {
  if (initialized) return;
  initialized = true;
  nodesState = readPersistedNodes(currentScope);
  rebuildSnapshot();
}

function syncPollTimer() {
  if (tunnelsState.size === 0) {
    if (pollTimer !== null) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    return;
  }
  if (pollTimer === null && typeof setInterval === "function") {
    pollTimer = setInterval(() => {
      void aiNetworkStore.pollActiveTunnels();
    }, 1500);
  }
}

export function normalizeAiPath(raw: string): string {
  const cleaned = raw.trim().replace(/[\r\n\t\0]/g, "");
  if (!cleaned) return "";
  return cleaned.startsWith("/") ? cleaned : `/${cleaned}`;
}

export function sanitizeForwardLabel(preset: AiPresetId, port: number, custom?: string): string {
  const base = (custom ?? "").trim() || `${getAiPreset(preset).labelPrefix}-${port}`;
  const normalized = base.replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "");
  const fallback = `${getAiPreset(preset).labelPrefix}-${port}`;
  return (normalized || fallback).slice(0, 64);
}

export function buildEndpointUrl(protocol: AiProtocol, host: string, port: number, path: string): string {
  const trimmedHost = host.trim();
  const formattedHost = trimmedHost.includes(":") && !trimmedHost.startsWith("[")
    ? `[${trimmedHost}]`
    : trimmedHost;
  const url = `${protocol}://${formattedHost}:${port}${normalizeAiPath(path)}`;
  return secureEndpoint(url, protocol.startsWith("ws") ? "ws" : "http");
}

export function buildAiNodeLinks(node: AiNetworkNode, runtime?: AiTunnelRuntime | null): AiNodeLinks {
  const localTunnelUrl = runtime
    ? buildEndpointUrl(node.protocol, "127.0.0.1", runtime.localPort, node.path)
    : node.role === "local"
      ? buildEndpointUrl(node.protocol, "127.0.0.1", node.remotePort, node.path)
      : null;

  const dnsHost = magicDnsHost(node.deviceId, node.serverHost);
  const magicDnsUrl = dnsHost ? buildEndpointUrl(node.protocol, dnsHost, node.remotePort, node.path) : null;

  const seenLan = new Set<string>();
  const lanUrls: string[] = [];
  for (const ip of node.lanIps) {
    const clean = ip.trim();
    if (!clean || seenLan.has(clean)) continue;
    seenLan.add(clean);
    lanUrls.push(buildEndpointUrl(node.protocol, clean, node.remotePort, node.path));
  }

  const virtualIp = node.virtualIp?.trim();
  const virtualLanUrl = virtualIp ? buildEndpointUrl(node.protocol, virtualIp, node.remotePort, node.path) : null;

  const primaryLocalLink = localTunnelUrl ?? magicDnsUrl ?? lanUrls[0] ?? virtualLanUrl ?? "";

  return {
    localTunnelUrl,
    magicDnsUrl,
    lanUrls,
    virtualLanUrl,
    primaryLocalLink,
  };
}

export function buildMcpExtensionConfig(node: AiNetworkNode, runtime?: AiTunnelRuntime | null): string {
  const links = buildAiNodeLinks(node, runtime);
  const transport = node.protocol === "ws" || node.protocol === "wss" ? "websocket" : "streamable-http";
  const serverKey = sanitizeForwardLabel(node.preset, node.remotePort, node.name).toLowerCase();
  return JSON.stringify({
    mcpServers: {
      [serverKey]: {
        url: links.primaryLocalLink || links.magicDnsUrl || "",
        transport,
        via: "aixnn-ai-zone",
        deviceId: node.deviceId,
        magicDns: links.magicDnsUrl,
        localTunnel: links.localTunnelUrl,
      },
    },
  }, null, 2);
}

export function buildAiNetworkBundle(
  nodes: AiNetworkNode[],
  tunnels: Record<string, AiTunnelRuntime>,
): string {
  return JSON.stringify({
    version: 1,
    generatedAt: new Date().toISOString(),
    nodes: nodes.map(node => {
      const runtime = tunnels[node.id] ?? null;
      const links = buildAiNodeLinks(node, runtime);
      return {
        id: node.id,
        name: node.name,
        preset: node.preset,
        protocol: node.protocol,
        role: node.role,
        deviceId: node.deviceId,
        deviceName: node.deviceName,
        primaryLocalLink: links.primaryLocalLink,
        localTunnelUrl: links.localTunnelUrl,
        magicDnsUrl: links.magicDnsUrl,
        lanUrls: links.lanUrls,
        virtualLanUrl: links.virtualLanUrl,
      };
    }),
  }, null, 2);
}

async function releaseTunnelResources(runtime: AiTunnelRuntime) {
  try {
    const active = await invoke<boolean>("remote_ctun_forward_status", { forwardId: runtime.forwardId }).catch(() => false);
    if (active) {
      await invoke("cancel_remote_ctun_port_forward", {
        request: { forward_id: runtime.forwardId },
      }).catch(() => {});
    }
  } finally {
    await invoke("close_remote_ctun_session", { ctunId: runtime.ctunId }).catch(() => {});
  }
}

export const aiNetworkStore = {
  getSnapshot() {
    ensureInitialized();
    return snapshotCache;
  },

  subscribe(listener: () => void) {
    ensureInitialized();
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  },

  setScope(scope: string) {
    ensureInitialized();
    const nextScope = scope || "local";
    if (nextScope === currentScope) return;
    const previousTunnels = [...tunnelsState.values()];
    tunnelsState = new Map();
    currentScope = nextScope;
    nodesState = readPersistedNodes(currentScope);
    notify();
    for (const runtime of previousTunnels) {
      void releaseTunnelResources(runtime);
    }
  },

  stopAllTunnels() {
    ensureInitialized();
    if (tunnelsState.size === 0) return;
    const previousTunnels = [...tunnelsState.values()];
    tunnelsState = new Map();
    notify();
    for (const runtime of previousTunnels) {
      void releaseTunnelResources(runtime);
    }
  },

  upsertNode(node: AiNetworkNode) {
    ensureInitialized();
    const normalized: AiNetworkNode = {
      ...node,
      path: normalizeAiPath(node.path),
    };
    const index = nodesState.findIndex(item => item.id === normalized.id);
    if (index >= 0) {
      nodesState = [normalized, ...nodesState.filter(item => item.id !== normalized.id)];
    } else {
      nodesState = [normalized, ...nodesState];
    }
    writePersistedNodes(currentScope, nodesState);
    notify();
    return normalized;
  },

  async removeNode(nodeId: string) {
    ensureInitialized();
    const runtime = tunnelsState.get(nodeId);
    if (runtime) {
      tunnelsState.delete(nodeId);
    }
    nodesState = nodesState.filter(item => item.id !== nodeId);
    writePersistedNodes(currentScope, nodesState);
    notify();
    if (runtime) {
      await releaseTunnelResources(runtime);
    }
  },

  async startTunnelWithExistingSession(
    nodeId: string,
    ctunId: string,
    destinationLabel: string,
  ): Promise<AiTunnelRuntime> {
    ensureInitialized();
    const existing = tunnelsState.get(nodeId);
    if (existing) {
      tunnelsState.delete(nodeId);
      notify();
      await releaseTunnelResources(existing);
    }
    const handle = await invoke<ForwardHandle>("start_remote_ctun_port_forward", {
      request: {
        ctun_id: ctunId,
        destination_label: destinationLabel,
        // Let the OS assign an ephemeral loopback port for AI Zone tunnels.
        local_port: null,
      },
    });
    const runtime: AiTunnelRuntime = {
      nodeId,
      ctunId,
      forwardId: handle.id,
      localPort: handle.local_port,
      destinationLabel,
      state: "listening",
    };
    tunnelsState.set(nodeId, runtime);
    nodesState = nodesState.map(item =>
      item.id === nodeId ? { ...item, destinationLabel } : item,
    );
    writePersistedNodes(currentScope, nodesState);
    notify();
    return runtime;
  },

  async connectNodeTunnel(
    nodeId: string,
    params: {
      deviceId: string;
      destinationLabel?: string;
      credential?: string;
      remembered?: boolean;
      mode?: ConnectAuthMode;
      attemptId?: string;
      onStage?: (stage: ConnectionStage) => void;
    },
  ): Promise<AiTunnelRuntime> {
    ensureInitialized();
    const session = await authorizeTool(
      params.deviceId,
      "forward",
      params.credential ?? "",
      Boolean(params.remembered),
      {
        mode: params.mode,
        attemptId: params.attemptId,
        onStage: params.onStage,
      },
    );
    try {
      const destinations = await invoke<string[]>("list_remote_forward_destinations", {
        ctunId: session.id,
      });
      if (!destinations.length) {
        throw new Error(
          "No published AI or port-forward service on the target device. Publish it in the target device's AI Zone first.",
        );
      }
      const chosen =
        params.destinationLabel && destinations.includes(params.destinationLabel)
          ? params.destinationLabel
          : destinations.length === 1
            ? destinations[0]
            : destinations.find(item => item.startsWith("ai-")) ?? "";
      if (!chosen) {
        throw new Error(
          `Target has multiple endpoints (${destinations.join(", ")}). Open the device's AI Zone tool to pick one.`,
        );
      }
      return await this.startTunnelWithExistingSession(nodeId, session.id, chosen);
    } catch (error) {
      await invoke("close_remote_ctun_session", { ctunId: session.id }).catch(() => {});
      throw error;
    }
  },

  async stopNodeTunnel(nodeId: string) {
    ensureInitialized();
    const runtime = tunnelsState.get(nodeId);
    if (!runtime) return;
    tunnelsState.delete(nodeId);
    notify();
    await releaseTunnelResources(runtime);
  },

  async pollActiveTunnels() {
    if (pollInFlight || tunnelsState.size === 0) return;
    pollInFlight = true;
    try {
      const entries = [...tunnelsState.entries()];
      let changed = false;
      for (const [nodeId, runtime] of entries) {
        const active = await invoke<boolean>("remote_ctun_forward_status", {
          forwardId: runtime.forwardId,
        }).catch(() => false);
        if (!active && tunnelsState.get(nodeId)?.forwardId === runtime.forwardId) {
          tunnelsState.delete(nodeId);
          changed = true;
          await invoke("close_remote_ctun_session", { ctunId: runtime.ctunId }).catch(() => {});
        }
      }
      if (changed) notify();
    } finally {
      pollInFlight = false;
    }
  },

  resetForTests(scope = "local") {
    if (pollTimer !== null) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    pollInFlight = false;
    tunnelsState = new Map();
    currentScope = scope;
    initialized = true;
    nodesState = readPersistedNodes(currentScope);
    notify();
  },
};

export function useAiNetwork() {
  return useSyncExternalStore(
    aiNetworkStore.subscribe,
    aiNetworkStore.getSnapshot,
    aiNetworkStore.getSnapshot,
  );
}
