import { tr } from "../i18n";
import "./DevicePanel.css";

export function PresenceBadge({ online }: { online?: boolean | null }) {
  const state = online === true ? "online" : online === false ? "offline" : "unknown";
  return <span className={`device-presence-badge is-${state}`}><span className="device-presence" aria-hidden="true" />{online === true ? tr("在线", "Online") : online === false ? tr("离线", "Offline") : tr("状态未知", "Unknown")}</span>;
}
