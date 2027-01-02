// Browser timers use a signed 32-bit millisecond delay, shorter than a 30-day session.
export const MAX_SESSION_TIMER_DELAY = 2_147_483_647;
export type ExpiryClock = {
    now(): number;
    schedule(callback: () => void, delay: number): number;
    cancel(handle: number): void;
};
export function scheduleSessionExpiry(expiresAt: string, onExpired: () => void, clock: ExpiryClock = {
    now: () => Date.now(),
    schedule: (callback, delay) => window.setTimeout(callback, delay),
    cancel: handle => window.clearTimeout(handle),
}): () => void {
    const expiry = Date.parse(expiresAt);
    let cancelled = false;
    let handle: number | undefined;
    const check = () => {
        if (cancelled) return;
        const remaining = expiry - clock.now();
        if (!Number.isFinite(expiry) || remaining <= 0) {
            onExpired();
            return;
        }
        handle = clock.schedule(check, Math.min(remaining, MAX_SESSION_TIMER_DELAY));
    };
    check();
    return () => {
        cancelled = true;
        if (handle !== undefined) clock.cancel(handle);
    };
}
