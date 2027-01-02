import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { AccountProfile } from "../types";

// Account settings only affect the optional browser link. The server resolves
// the final grant atomically, including when primary selection changes mid-form.
export function useSshIssuePolicy() {
  const [hasPrimary, setHasPrimary] = useState(false);
  useEffect(() => {
    let active = true;
    void invoke<AccountProfile>("control_plane_account_profile").then(profile => {
      if (active) setHasPrimary(Boolean(profile.has_primary_device));
    }).catch(() => { /* The token endpoint also enforces browser access. */ });
    return () => { active = false; };
  }, []);
  return { hasPrimary };
}
