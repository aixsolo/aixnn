/** Only literal local addresses may retain a caller's plaintext scheme. */
export function localAddress(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host === "::1") return true;
  if (host.includes(":")) return /^(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):/.test(host);
  const octets = host.split(".");
  if (octets.length !== 4 || !octets.every(x => /^\d{1,3}$/.test(x) && Number(x) <= 255)) return false;
  const [a, b] = octets.map(Number);
  return a === 127 || a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254);
}

export function secureEndpoint(raw: string, kind: "http" | "ws" = "http"): string {
  const url = new URL(raw);
  if (url.username || url.password || ![kind + ":", kind + "s:"].includes(url.protocol)) {
    throw new Error("Invalid endpoint");
  }
  return localAddress(url.hostname) ? raw : raw.replace(new RegExp("^" + kind + ":", "i"), kind + "s:");
}
