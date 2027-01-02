// Retry only interruptions. A denial, explicit close or expired grant must
// never turn into a new request for credentials or approval.
const limitPattern = /^(?:Control plane request failed\s*\((?:HTTP\s*)?429\)|控制平面请求失败\s*[（(]HTTP\s*429[）)]|HTTP\s+429(?: Too Many Requests)?)(?: retry_after=(\d{1,7}))?$/i;

export function isConnectionRateLimit(reason: string) {
  return limitPattern.test(reason.trim());
}

function waitingForReceiver(reason: string) {
  return /^(?:Unable to reach the configured control plane|Control plane request failed \((?:HTTP )?(?:408|500|502|503|504|522|524)\))$/i.test(reason) ||
    /^(?:device_not_ready|Target device is not ready(?:\.|$)|对方设备尚未就绪(?:，|$))/i.test(reason);
}

export function transientDesktopFailure(reason: string) {
  if (/auth|credential|expired|denied|revoked|forbidden|cancel|approval|permission|not granted|rejected|declined|not accepted|idle|主动|拒绝|授权|权限|过期|取消/i.test(reason)) return false;
  return isConnectionRateLimit(reason) || waitingForReceiver(reason) ||
    /connection (?:is closed|closed|lost|reset|refused)|transport.*closed|unknown or closed CTUN handle|timed out|timeout|offline|not online|unreachable|network error|离线|超时|连接已中断/i.test(reason);
}

export function recoveryDelay(attempt: number, reason = ""): number | undefined {
  if (!Number.isSafeInteger(attempt) || attempt < 0 || (reason && !transientDesktopFailure(reason))) return;
  const limit = limitPattern.exec(reason.trim());
  if (limit) {
    // Earlier transport failures say nothing about the server's rate window.
    // Without a header, probe at most once a minute.
    if (limit[1]) return Math.min(2_147_000, Math.max(1, Number(limit[1]))) * 1000;
    return 60_000;
  }
  const quick = [500, 1200, 2500, 5000, 10000, 15000, 20000];
  if (attempt < quick.length) return quick[attempt];
  if (!reason) return;
  // Long outages should not strand an open tab. Stay below the receiver's
  // per-device admission budget and allow cancellation throughout the wait.
  return attempt === quick.length ? 60_000 : 120_000;
}

// A receiver admits 20 connects per 15 minutes. Count even successful
// reconnects so a flapping session cannot consume the whole allowance.
// Leave room for manual connections and other windows.
export class DesktopRetryBudget {
  private attempts = new Map<string, number[]>();
  private retryAfter = new Map<string, number>();

  defer(device: string, deadline: number) {
    this.retryAfter.set(device, Math.max(deadline, this.retryAfter.get(device) ?? 0));
  }

  availableAt(device: string, now: number, automatic: boolean) {
    const until = this.retryAfter.get(device) ?? 0;
    if (until <= now) this.retryAfter.delete(device);
    const recent = (this.attempts.get(device) ?? []).filter(time => time + 900_000 > now);
    if (recent.length) this.attempts.set(device, recent);
    else this.attempts.delete(device);
    const budget = automatic && recent.length >= 16 ? recent[recent.length - 16] + 900_000 : 0;
    return Math.max(now, until, budget);
  }

  record(device: string, now: number) {
    this.attempts.set(device, [...(this.attempts.get(device) ?? []).slice(-15), now]);
  }
}

// A half-open transport can survive a host restart for two minutes. Require
// both lanes to be silent and a previously working desktop before replacing it.
export function shouldReplaceDesktopSession(empty: number, picture: number, reply: number, now: number) {
  return empty >= 2 && picture > 0 && now - Math.max(picture, reply) >= 8500;
}

// Minimum spacing between automatic focus-triggered reconnect attempts so simultaneous
// window focus / visibilitychange / native onFocusChanged events never trigger duplicates.
export const FOCUS_RECONNECT_COOLDOWN_MS = 2000;

export interface FocusReconnectCheck {
  disconnected: boolean;
  reconnecting: boolean;
  requiresAuthorization: boolean;
  manuallyCancelled: boolean;
  nonRetryable: boolean;
  rateLimited: boolean;
  budgetAvailableAt: number;
  lastFocusAttemptAt: number;
  now: number;
}

// Returns true when switching back to the Tauri window should immediately reconnect
// an interrupted or idle-disconnected desktop/view tab while respecting explicit
// user actions, auth prompts, HTTP 429 cooldowns, and the 15-minute retry budget.
export function shouldAutoReconnectOnFocus(input: FocusReconnectCheck): boolean {
  if (!input.disconnected || input.reconnecting) return false;
  if (input.requiresAuthorization || input.manuallyCancelled || input.nonRetryable) return false;
  if (input.rateLimited || input.budgetAvailableAt > input.now) return false;
  return input.lastFocusAttemptAt === 0 || input.now - input.lastFocusAttemptAt >= FOCUS_RECONNECT_COOLDOWN_MS;
}
