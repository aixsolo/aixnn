import { useCallback, useEffect, useRef, useState } from "react";
import { clearWebSession, loadWebSession, saveWebSession, WEB_SESSION_KEY, type StoredWebSession } from "./preferences";
import { scheduleSessionExpiry } from "./admin-session";

// Each login owns a fresh component tree. Late callbacks belong to the old
// generation even if the same account signs in again.
export function useWebSession() {
  const [state, setState] = useState(() => ({ session: loadWebSession(), generation: 0, error: "" }));
  const current = useRef(state);
  const adopt = useCallback((session: StoredWebSession | null, error = "") => {
    current.current = { session, generation: current.current.generation + 1, error };
    setState(current.current);
  }, []);

  const sync = useCallback(() => {
    const next = loadWebSession();
    if (next?.accessToken !== current.current.session?.accessToken) adopt(next);
  }, [adopt]);

  useEffect(() => {
    const changed = (e: StorageEvent) => {
      if (e.key === WEB_SESSION_KEY || e.key === null) sync();
    };
    const resume = (e: PageTransitionEvent) => { if (e.persisted) sync(); };
    window.addEventListener("storage", changed);
    window.addEventListener("pageshow", resume);
    sync();
    return () => {
      window.removeEventListener("storage", changed);
      window.removeEventListener("pageshow", resume);
    };
  }, [sync]);

  const isCurrent = useCallback(() => current.current === state, [state]);
  const signIn = useCallback((session: StoredWebSession) => {
    if (!isCurrent()) return;
    const stored = loadWebSession();
    if (stored && stored.accessToken !== state.session?.accessToken) {
      adopt(stored);
      return;
    }
    saveWebSession(session);
    adopt(session);
  }, [adopt, isCurrent, state.session]);
  const signOut = useCallback((error = "") => {
    if (!isCurrent()) return;
    // Another tab may already have signed in while its event is queued.
    const stored = loadWebSession();
    if (stored && stored.accessToken !== state.session?.accessToken) {
      adopt(stored);
      return;
    }
    clearWebSession();
    adopt(null, error);
  }, [adopt, isCurrent, state.session]);
  useEffect(() => {
    if (state.session?.expiresAt) return scheduleSessionExpiry(state.session.expiresAt, () => signOut());
  }, [state.session, signOut]);
  return { ...state, signIn, signOut, isCurrent };
}

export type WebSession = ReturnType<typeof useWebSession>;
