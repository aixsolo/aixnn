import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { localizeError, tr } from "../i18n";
import type { ControlPlaneConfig } from "../types";

export function LocalDeviceNotice({ id, name, config, refresh, signIn }: {
  id: string;
  name?: string;
  config: ControlPlaneConfig | null;
  refresh: () => void;
  signIn?: () => void;
}) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const sync = async () => {
    if (!config?.authenticated || !config.account_id) { signIn?.(); return; }
    setPending(true);
    setError("");
    try {
      await invoke("control_plane_ensure_local_device", { deviceId: id, accountId: config.account_id });
      refresh();
    } catch (cause) {
      setError(String(cause).includes("(409)")
        ? tr("此 ID 已绑定或不可认领。请核对登录账号，换账号需由原账号先转移设备。", "This ID is already bound or unavailable. Check your account or transfer the device from the original account.")
        : localizeError(cause));
    } finally { setPending(false); }
  };
  const mismatch = config?.authenticated && config.local_owner_mismatch;
  return <div className="local-device-notice">
    <strong>{name || tr("本机", "This device")}{name && tr("（本机）", " (this device)")} · {id}</strong>
    {mismatch ? <div role="status">{tr(
      "本机绑定的账号与当前登录账号不同。下方列表属于当前账号。请登录原账号，或由原账号发起设备转移。",
      "This device is linked to another account. The list below belongs to the signed-in account. Sign in with the original account or transfer the device from that account.",
    )}</div> : <div>{config?.authenticated
      ? tr("当前账号的设备列表中没有本机，无法加入局域网。", "This device is missing from this account and cannot join a LAN.")
      : tr("请登录本机绑定的账号。", "Sign in to the account linked to this device.")}</div>}
    {error && <div role="alert">{error}</div>}
    {!mismatch && <button className="text-button" type="button" disabled={pending} onClick={sync}>
      {config?.authenticated ? tr("重新同步本机", "Sync this device") : tr("登录账户", "Sign in")}
    </button>}
  </div>;
}
