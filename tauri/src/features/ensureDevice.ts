// A retry starts with the native ownership check. Never replay the claim itself.
export function ensureDeviceUntilReady(
  ensure: () => Promise<unknown>,
  ready: () => void,
  transient: (error: unknown) => boolean,
  failed: (error: unknown) => void,
) {
  let active = true;
  let pending = false;
  let attempts = 0;
  let timer: number | undefined;
  function stop() {
    active = false;
    window.clearTimeout(timer);
    window.removeEventListener("focus", attempt);
    window.removeEventListener("online", attempt);
  }
  function attempt() {
    if (!active || pending) return;
    window.clearTimeout(timer);
    pending = true;
    void ensure().then(() => {
      if (!active) return;
      stop();
      ready();
    }, error => {
      pending = false;
      if (!active) return;
      if (!transient(error)) {
        stop();
        failed(error);
      } else if (attempts < 3) {
        timer = window.setTimeout(attempt, 2000 * 2 ** attempts++);
      } else {
        // Remain subscribed for recovery even after the automatic retry budget.
        failed(error);
      }
    });
  }
  window.addEventListener("focus", attempt);
  window.addEventListener("online", attempt);
  attempt();
  return stop;
}
