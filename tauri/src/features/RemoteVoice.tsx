import { useEffect, useRef, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Mic, Phone, PhoneOff } from "lucide-react";
import { PcmPlayback, NativePcmPlayback, type AudioPlayback, type AudioOutput } from "./RemoteAudio";
import { tr, localizeError, useI18n } from "../i18n";
import "./RemoteVoice.css";
export type VoicePacket = { request_id: string; voice_id: string; state: "pending" | "running" | "stopped"; sample_rate: number; channels: number; sequence: number; samples: number[]; message: string | null };
type Owner = { id: string; player: AudioPlayback; stopped: boolean; timer?: number };
async function play(owner: Owner, packet: VoicePacket) {
  if (packet.voice_id !== owner.id) throw new Error("Voice response identity mismatch");
  await owner.player.enqueue({ ...packet, audio_id: packet.voice_id, state: packet.state === "pending" ? "starting" : packet.state, message: packet.message });
}
/** Native microphone capture is toggled only by this local user's gesture. */
export function RemoteVoice({ ctunId, enabled, renderControls }: { ctunId: string; enabled: boolean; renderControls?: (controls: ReactNode) => ReactNode }) {
  useI18n();
  const [phase, setPhase] = useState("off"), [microphone, setMicrophone] = useState(false), [error, setError] = useState("");
  const desiredMic = useRef(false), micGeneration = useRef(0);
  const [outputs, setOutputs] = useState<AudioOutput[]>([]), [output, setOutput] = useState("");
  const owner = useRef<Owner | null>(null), live = useRef(true), allowed = useRef(enabled), mic = useRef(false);
  const serial = useRef<Promise<unknown>>(Promise.resolve()); allowed.current = enabled;
  const rpc = (item: Owner, operation: "start" | "exchange" | "stop") => {
    const requestId = crypto.randomUUID();
    const result = serial.current.catch(() => {}).then(async () => {
      if (operation !== "stop" && (!live.current || !allowed.current || item.stopped || owner.current !== item)) throw new Error("Voice stopped");
      const packet = await invoke<VoicePacket>("remote_ctun_voice", { request: { ctun_id: ctunId, request_id: requestId, operation, voice_id: item.id, local_microphone: operation !== "stop" && mic.current } });
      if (packet.request_id !== requestId || packet.voice_id !== item.id) throw new Error("Voice response identity mismatch");
      return packet;
    }); serial.current = result; return result;
  };
  const release = (item: Owner) => { if (item.stopped) return; item.stopped = true; desiredMic.current = false; mic.current = false; ++micGeneration.current; if (live.current) setMicrophone(false); if (item.timer !== undefined) window.clearTimeout(item.timer); item.player.close(); if (owner.current === item) owner.current = null; void rpc(item, "stop").catch(() => {}); };
  useEffect(() => { live.current = true; return () => { live.current = false; if (owner.current) release(owner.current); }; }, [ctunId]);
  useEffect(() => { if (!enabled) { desiredMic.current = false; ++micGeneration.current; mic.current = false; setMicrophone(false); if (owner.current) release(owner.current); setPhase("off"); } }, [enabled]);
  useEffect(() => { let disposed = false; void invoke<AudioOutput[]>("list_native_audio_outputs").then(values => { if (!disposed) setOutputs(values); }).catch(() => {}); return () => { disposed = true; }; }, []);
  const toggleMic = async (checked: boolean) => { desiredMic.current = checked; const generation = ++micGeneration.current; if (!checked) { mic.current = false; setMicrophone(false); return; } try { const granted = await invoke<boolean>("request_local_microphone_permission"); if (!granted) throw new Error("Microphone permission was not granted"); if (live.current && allowed.current && desiredMic.current && generation === micGeneration.current) { mic.current = true; setMicrophone(true); } } catch (reason) { if (live.current) setError(localizeError(reason)); } };
  const start = async () => {
    if (!live.current || !allowed.current || owner.current) return;
    setError(""); let item: Owner | null = null;
    try {
      item = { id: crypto.randomUUID(), player: output ? new NativePcmPlayback(output) : new PcmPlayback(new AudioContext({ latencyHint: "interactive" })), stopped: false }; owner.current = item; setPhase("pending"); await item.player.resume();
      if (item.stopped || !live.current) return;
      const initial = await rpc(item, "start"); if (item.stopped || !live.current) return;
      if (initial.state === "stopped") throw new Error(initial.message || "Voice stopped");
      const active = item;
      const poll = async () => { if (active.stopped || !live.current) return; try { const packet = await rpc(active, "exchange"); if (active.stopped || !live.current) return; if (packet.state === "stopped") throw new Error(packet.message || "Voice ended"); await play(active, packet); if (!live.current || active.stopped) return; setPhase(packet.state); active.timer = window.setTimeout(() => void poll(), packet.state === "pending" ? 200 : 25); } catch (reason) { if (!active.stopped) { release(active); if (live.current) { setPhase("off"); setError(localizeError(reason)); } } } }; void poll();
    } catch (reason) { const report = !item || !item.stopped; if (item) release(item); if (live.current && report) { setPhase("off"); setError(localizeError(reason)); } }
  };
  const controls = <section className="remote-voice" aria-label={tr("双向语音", "Voice call")}><label>{tr("播放到", "Play to")}<select aria-label={tr("语音输出", "Voice output")} value={output} disabled={phase !== "off"} onChange={event => setOutput(event.target.value)}><option value="">{tr("默认扬声器", "Default speakers")}</option>{outputs.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label><button className="outline" disabled={!enabled} onClick={() => { if (owner.current) { release(owner.current); setPhase("off"); } else void start(); }}>{phase === "off" ? <Phone size={16} aria-hidden="true" /> : <PhoneOff size={16} aria-hidden="true" />}{phase === "off" ? tr("开始语音", "Start voice call") : tr("结束语音", "End voice call")}</button><label><Mic size={16} aria-hidden="true" /><input type="checkbox" checked={microphone} disabled={!enabled} onChange={event => void toggleMic(event.target.checked)} />{tr("发送本机麦克风", "Send my microphone")}</label><span role="status">{phase === "pending" ? tr("等待对方接听", "Waiting for the other device to accept") : phase === "running" ? tr("语音已连接", "Voice connected") : tr("语音已关闭", "Voice is off")}</span>{error && <p role="alert" className="connection-error">{error}</p>}</section>;
  return <>{renderControls ? renderControls(controls) : controls}</>;
}

/** Target playback requires Accept so AudioContext resumes in a user gesture. */
export function IncomingVoice() {
  useI18n();
  const [incoming, setIncoming] = useState<{ voice_id: string; accepted: boolean }[]>([]), [microphone, setMicrophone] = useState(false), [error, setError] = useState("");
  const desiredMic = useRef(false), micGeneration = useRef(0);
  const [outputs, setOutputs] = useState<AudioOutput[]>([]), [output, setOutput] = useState("");
  const owner = useRef<Owner | null>(null), live = useRef(true), mic = useRef(false), serial = useRef<Promise<unknown>>(Promise.resolve());
  const command = <T,>(name: string, args: Record<string, unknown> = {}): Promise<T> => { const result = serial.current.catch(() => {}).then(() => invoke<T>(name, args)); serial.current = result; return result; };
  const release = (item: Owner) => { if (item.stopped) return; item.stopped = true; desiredMic.current = false; mic.current = false; ++micGeneration.current; if (live.current) setMicrophone(false); if (item.timer !== undefined) window.clearTimeout(item.timer); item.player.close(); if (owner.current === item) owner.current = null; mic.current = false; if (live.current) setMicrophone(false); void command("stop_incoming_voice", { voiceId: item.id }).catch(() => {}); };
  useEffect(() => { live.current = true; let timer: number; const scan = async () => { try { const sessions = await invoke<{ voice_id: string; accepted: boolean }[]>("incoming_voice_sessions"); if (!live.current) return; setIncoming(sessions); if (owner.current && !sessions.some(item => item.voice_id === owner.current!.id)) release(owner.current); } catch (reason) { if (live.current) setError(localizeError(reason)); } if (live.current) timer = window.setTimeout(() => void scan(), 750); }; void scan(); return () => { live.current = false; window.clearTimeout(timer); if (owner.current) release(owner.current); }; }, []);
  const accept = async (id: string) => {
    if (!live.current || owner.current) return; setError(""); let item: Owner | null = null;
    try { item = { id, player: output ? new NativePcmPlayback(output) : new PcmPlayback(new AudioContext({ latencyHint: "interactive" })), stopped: false }; owner.current = item; await item.player.resume(); if (!live.current || item.stopped) return; await command("accept_incoming_voice", { voiceId: id }); if (!live.current || item.stopped) return; const active = item;
      const poll = async () => { if (!live.current || active.stopped) return; try { const packet = await command<VoicePacket>("poll_incoming_voice", { voiceId: id, localMicrophone: mic.current }); if (!live.current || active.stopped) return; if (packet.state === "stopped") throw new Error(packet.message || "Voice ended"); await play(active, packet); if (!live.current || active.stopped) return; active.timer = window.setTimeout(() => void poll(), 25); } catch (reason) { if (!active.stopped) { release(active); if (live.current) setError(localizeError(reason)); } } }; void poll();
    } catch (reason) { if (item) release(item); if (live.current) setError(localizeError(reason)); }
  };
  useEffect(() => { let disposed = false; void invoke<AudioOutput[]>("list_native_audio_outputs").then(values => { if (!disposed) setOutputs(values); }).catch(() => {}); return () => { disposed = true; }; }, []);
  const toggleMic = async (checked: boolean) => { desiredMic.current = checked; const generation = ++micGeneration.current; if (!checked) { mic.current = false; setMicrophone(false); return; } try { const item = owner.current; const granted = await invoke<boolean>("request_local_microphone_permission"); if (!granted) throw new Error("Microphone permission was not granted"); if (live.current && desiredMic.current && generation === micGeneration.current && item && !item.stopped && owner.current === item) { mic.current = true; setMicrophone(true); } } catch (reason) { if (live.current) setError(localizeError(reason)); } };
  if (!incoming.length && !error) return null;
  return <section className="remote-voice incoming-voice" aria-label={tr("来电语音", "Incoming voice call")}><label>{tr("播放到", "Play to")}<select aria-label={tr("语音输出", "Voice output")} value={output} disabled={Boolean(owner.current)} onChange={event => setOutput(event.target.value)}><option value="">{tr("默认扬声器", "Default speakers")}</option>{outputs.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>{incoming.map(item => <div key={item.voice_id}><span>{tr("远端请求语音通话", "The remote device requests a voice call")}</span>{!item.accepted && <button className="outline" onClick={() => void accept(item.voice_id)}>{tr("接听语音", "Accept voice call")}</button>}<button className="outline" onClick={() => { if (owner.current?.id === item.voice_id) release(owner.current); else void command("stop_incoming_voice", { voiceId: item.voice_id }); }}>{tr("结束语音", "End voice call")}</button>{item.accepted && <label><input type="checkbox" checked={microphone} onChange={event => void toggleMic(event.target.checked)} />{tr("发送本机麦克风", "Send my microphone")}</label>}</div>)}{error && <p role="alert" className="connection-error">{error}</p>}</section>;
}
