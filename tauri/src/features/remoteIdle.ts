export const idleOptions = [5, 10, 15, 30, 60, 120];
const key = "aixnn.remoteIdleMinutes";
const defaultMinutes = 30;

export function remoteIdleMinutes() {
  try {
    const minutes = Number(window.localStorage.getItem(key));
    if (idleOptions.includes(minutes)) return minutes;
  } catch { /* Storage may be unavailable in a restricted webview. */ }
  return defaultMinutes;
}

export function saveRemoteIdleMinutes(minutes: number) {
  if (!idleOptions.includes(minutes)) return false;
  try {
    window.localStorage.setItem(key, String(minutes));
    return true;
  } catch {
    return false;
  }
}
