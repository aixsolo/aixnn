import type { DeviceConnectionInfo } from "../types";

export const SSH_PORT = 12222;

/** Hostname of the configured control plane. Callers pass the live server, not a fixed public domain. */
export function controlPlaneHost(baseUrl: string | null | undefined): string | null {
  if (!baseUrl) return null;
  try {
    const host = new URL(baseUrl).hostname.toLowerCase().replace(/\.$/, "");
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(host)) return null;
    return host;
  } catch { return null; }
}

/** Device label plus the configured server host. Underscores are not legal in a hostname. */
export function magicDnsHost(deviceId: string | null | undefined, serverHost: string | null | undefined): string | null {
  const suffix = controlPlaneHost(serverHost?.includes("://") ? serverHost : serverHost ? `https://${serverHost}` : null);
  const label = (deviceId ?? "").trim().toLowerCase().replace(/_/g, "-");
  if (!suffix || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return null;
  return `${label}.${suffix}`;
}

/** Token-based MagicDNS hostname (`mdns-<token>.<suffix>`) used for scoped SSH and WebSSH links. */
export function magicDnsTokenHost(token: string | null | undefined, serverHost: string | null | undefined): string | null {
  const suffix = controlPlaneHost(serverHost?.includes("://") ? serverHost : serverHost ? `https://${serverHost}` : null);
  const cleanToken = (token ?? "").trim().toLowerCase();
  if (!suffix || !/^[a-z0-9]{16,64}$/.test(cleanToken)) return null;
  return `mdns-${cleanToken}.${suffix}`;
}

export function sshCommand(host: string): string {
  return `ssh ${host} -p ${SSH_PORT}`;
}

export function sshCommandWithUser(host: string, username?: string | null): string {
  const cleanUser = (username ?? "").trim();
  return cleanUser ? `ssh ${cleanUser}@${host} -p ${SSH_PORT}` : sshCommand(host);
}

function ipv4(value: string): [number, number, number, number] | null {
  const parts = value.split(".");
  if (parts.length !== 4) return null;
  const numbers = parts.map(part => /^\d{1,3}$/.test(part) && !(part.length > 1 && part.startsWith("0")) ? Number(part) : 256);
  if (numbers.some(number => number > 255)) return null;
  return numbers as [number, number, number, number];
}

/** LAN addresses only. Virtual overlay, public, and loopback addresses are not included. */
export function lanAddresses(info: DeviceConnectionInfo | null | undefined): string[] {
  const seen = new Set<string>();
  return (info?.addresses ?? []).flatMap(address => {
    const ip = ipv4(address.ip);
    if (!ip || !(ip[0] === 10 || (ip[0] === 172 && ip[1] >= 16 && ip[1] <= 31) || (ip[0] === 192 && ip[1] === 168)) || seen.has(address.ip)) return [];
    seen.add(address.ip);
    return [address.ip];
  });
}
