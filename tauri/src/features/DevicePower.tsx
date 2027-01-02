import { invoke } from "@tauri-apps/api/core";
import { LoaderCircle, Moon, Power, RotateCw } from "lucide-react";
import { useRef, useState, type ReactNode } from "react";
import { ModalShell, Popover } from "../components/ui";
import { localizeError, tr } from "../i18n";

const choices = [
  ["sleep", Moon, "睡眠", "Sleep"],
  ["restart", RotateCw, "重启", "Restart"],
  ["shutdown", Power, "关机", "Shut down"],
] as const;

export type PowerAction = typeof choices[number][0];

function powerError(reason: unknown, local: boolean) {
  if (!local && /timed out|closed|connection lost/i.test(String(reason))) {
    return tr("设备已断开或响应超时，请检查设备状态后再操作。", "The device disconnected or timed out. Check its status before trying again.");
  }
  if (!local && /^Invalid host control request: unknown variant/.test(String(reason))) {
    return tr("对方设备暂不支持此操作，请先更新该设备上的 AixNN。", "Update AixNN on the target device to use this action.");
  }
  return localizeError(reason);
}

export function DevicePowerMenu({ select }: { select: (action: PowerAction) => void }) {
  return <Popover
    triggerId="tool-power"
    triggerClassName="device-power-trigger"
    triggerLabel={tr("电源", "Power")}
    triggerIcon={<span className="device-function-icon" data-tool="power"><Power size={22} strokeWidth={1.8} /></span>}
  >
    {choices.map(([action, Icon, zh, en], index) => (
      <button type="button" key={action} data-action={action} autoFocus={index === 0}
        onClick={() => select(action)}
        onKeyDown={event => {
          if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
          event.preventDefault();
          const next = index + (event.key === "ArrowDown" ? 1 : -1);
          event.currentTarget.parentElement?.querySelectorAll("button")[(next + choices.length) % choices.length]?.focus();
        }}>
        <Icon size={16} aria-hidden="true" />{tr(zh, en)}
      </button>
    ))}
  </Popover>;
}

type PowerDialogProps = {
  action: PowerAction;
  deviceId: string;
  deviceName: string;
  local: boolean;
  ctunId: string;
  authorization: ReactNode;
  onClose: () => void;
  onFinished: () => void;
};

export function DevicePowerDialog({ action, deviceId, deviceName, local, ctunId, authorization, onClose, onFinished }: PowerDialogProps) {
  const [sending, setSending] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(null);
  const submitted = useRef(false);
  const [, Icon, zh, en] = choices.find(([value]) => value === action)!;
  const label = tr(zh, en);
  const confirm = async () => {
    if (submitted.current || (!local && !ctunId)) return;
    submitted.current = true;
    setSending(true);
    try {
      if (local) await invoke("run_local_system_action", { action });
      else await invoke("run_remote_ctun_system_action", { ctunId, action });
      setResult({ ok: true, message: tr(`已发送${zh}指令。`, `${en} requested.`) });
    } catch (reason) {
      setResult({ ok: false, message: powerError(reason, local) });
    } finally {
      setSending(false);
      onFinished();
    }
  };
  return <ModalShell className="device-power-dialog" title={label} icon={<Icon size={18} />} closeDisabled={sending} close={() => { if (!sending) onClose(); }}>
    <div className="device-dialog-context">
      <div className="device-dialog-identity">
        <strong>{deviceName || deviceId}{local && tr("（本机）", " (this device)")}</strong>
        <code>{deviceId}</code>
      </div>
    </div>
    {result ? <>
      <p role={result.ok ? "status" : "alert"} className={result.ok ? undefined : "connection-error"}>{result.message}</p>
      <div className="modal-actions"><button type="button" className="outline" onClick={onClose}>{tr("完成", "Done")}</button></div>
    </> : local || ctunId || sending ? <>
      <p>{action === "sleep"
        ? tr("睡眠会中断连接，设备唤醒后才能重新连接。", "Sleep disconnects active sessions until the device wakes up.")
        : tr("此操作会断开连接，未保存的内容可能丢失。", "This will disconnect active sessions. Unsaved work may be lost.")}</p>
      <div className="modal-actions">
        <button type="button" className="outline" disabled={sending} onClick={onClose}>{tr("取消", "Cancel")}</button>
        <button type="button" className={action === "sleep" ? "primary" : "danger-button"} disabled={sending} onClick={() => void confirm()}>
          {sending && <LoaderCircle size={16} className="spin" aria-hidden="true" />}
          {tr(`确认${zh}`, `Confirm ${en.toLowerCase()}`)}
        </button>
      </div>
    </> : <>
      <p>{tr("电源操作需要远程控制权限。连接后还需确认操作。", "Power actions require remote control access. You’ll confirm the action after connecting.")}</p>
      {authorization}
    </>}
  </ModalShell>;
}
