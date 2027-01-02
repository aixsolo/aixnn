/** Links identify a device only. They never carry credentials or permissions. */
export function parseDeviceTarget(input: string): string | null {
  const value = input.trim();
  // Enforce canonical 12-digit numeric device IDs (allowing leading zeros for
  // legacy 6-11 digit numeric IDs zero-padded on the left).
  const valid = (id: string) => /^[0-9]{12}$/.test(id);
  if (valid(value)) return value;
  if (value.length > 256) return null;
  try {
    const url = new URL(value);
    if (url.protocol !== "aixnn:" || url.hostname !== "device" || url.username || url.password || url.port || url.search || url.hash) return null;
    const id = url.pathname.slice(1);
    return valid(id) ? id : null;
  } catch { return null; }
}
export function deviceLink(deviceId: string): string {
  if (parseDeviceTarget(deviceId) !== deviceId) return "";
  return `aixnn://device/${deviceId}`;
}

export type ConnectionTarget = { kind: "device"; device_id: string };

export function parseConnectionTarget(input: string): ConnectionTarget | null {
  const value = input.trim();
  // Keep legacy callers compatible while refusing URL normalization here.
  if (value.includes(":") && !/^aixnn:\/\/device\/[0-9]{12}$/.test(value)) return null;
  const device = parseDeviceTarget(value);
  return device ? { kind: "device", device_id: device } : null;
}
