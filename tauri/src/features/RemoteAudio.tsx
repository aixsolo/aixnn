import { useEffect, useRef, useState, type MutableRefObject, type ReactNode } from "react";
import { Volume2, VolumeX } from "lucide-react";
import { invoke } from "@tauri-apps/api/core";
import { tr, localizeError, useI18n } from "../i18n";
import "./RemoteAudio.css";

export type AudioPacket = {
  source?: "system" | "microphone"; request_id: string; audio_id: string; sample_rate: number; channels: number;
  sequence: number; samples: number[]; state: "starting" | "running" | "stopped" | "unavailable" | "error";
  message: string | null;
};

/** Playback memory and scheduled latency stay bounded even after a slow frame RPC. */
export class PcmPlayback {
  private gain: GainNode;
  private sources = new Set<AudioBufferSourceNode>();
  private until = 0;
  private lastSequence = -1;
  private closed = false;
  constructor(private context: AudioContext) {
    this.gain = context.createGain();
    this.gain.connect(context.destination);
  }
  async resume() { await this.context.resume(); }
  volume(value: number) { this.gain.gain.value = Math.min(1, Math.max(0, value)); }
  enqueue(packet: AudioPacket) {
    if (this.closed) return;
    if (packet.sample_rate !== 48000 || packet.channels !== 2 || packet.samples.length > 3840 || packet.samples.length % 2 !== 0 || !Number.isSafeInteger(packet.sequence) || packet.sequence < 0 || packet.samples.some(value => !Number.isInteger(value) || value < -32768 || value > 32767)) {
      throw new Error("Invalid remote audio packet");
    }
    if (!packet.samples.length || packet.sequence <= this.lastSequence) return;
    this.lastSequence = packet.sequence;
    if (this.until - this.context.currentTime > 0.3 || this.sources.size >= 10) {
      this.flush();
    }
    const frames = packet.samples.length / packet.channels;
    const buffer = this.context.createBuffer(packet.channels, frames, packet.sample_rate);
    for (let channel = 0; channel < packet.channels; channel++) {
      const target = buffer.getChannelData(channel);
      for (let frame = 0; frame < frames; frame++) target[frame] = packet.samples[frame * packet.channels + channel] / 32768;
    }
    const source = this.context.createBufferSource();
    source.buffer = buffer; source.connect(this.gain);
    source.onended = () => { source.disconnect(); this.sources.delete(source); };
    this.sources.add(source);
    const start = Math.max(this.until, this.context.currentTime + 0.025);
    source.start(start); this.until = start + frames / packet.sample_rate;
  }
  private flush() {
    for (const source of this.sources) {
      source.onended = null;
      try { source.stop(); } catch { /* A source may already have ended. */ }
      source.disconnect();
    }
    this.sources.clear(); this.until = 0;
  }
  close() {
    if (this.closed) return;
    this.closed = true; this.flush(); this.gain.disconnect();
    void this.context.close().catch(() => {});
  }
}

export type AudioOutput = { id: string; name: string; virtual_loopback: boolean };
export type AudioPlayback = { resume(): Promise<void>; volume(value: number): void; enqueue(packet: AudioPacket): void | Promise<void>; close(): void };
/** Routes PCM into a real OS output, including BlackHole and VB-CABLE. */
export class NativePcmPlayback implements AudioPlayback {
  private id: string | null = null;
  private closed = false;
  private gain = 1;
  private lastSequence = -1;
  private outputSequence = 0;
  private lastPush = 0;
  constructor(private deviceId: string) {}
  async resume() {
    if (this.closed) return;
    const result = await invoke<{id: string}>("open_native_audio_output", { deviceId: this.deviceId });
    if (this.closed) { await invoke("close_native_audio_output", { playbackId: result.id }); return; }
    this.id = result.id;
  }
  volume(value: number) {
    this.gain = Math.min(1, Math.max(0, value));
    if (this.id) void invoke("set_system_audio_gain", { playbackId: this.id, gain: this.gain }).catch(() => {});
  }
  async stream(ctunId: string, audioId: string) {
    if (this.closed || !this.id) return;
    await invoke("stream_system_audio", { ctunId, audioId, playbackId: this.id, gain: this.gain });
  }
  async enqueue(packet: AudioPacket) {
    if (this.closed || !this.id) return;
    if (packet.sample_rate !== 48000 || packet.channels !== 2 || packet.samples.length > 3840 || packet.samples.length % 2 !== 0 || !Number.isSafeInteger(packet.sequence) || packet.sequence < 0 || packet.samples.some(value => !Number.isInteger(value) || value < -32768 || value > 32767)) throw new Error("Invalid remote audio packet");
    // Legacy peers keep the same wire sequence throughout silence. Keep the
    // output route alive without treating empty reads as fresh audio.
    if (packet.samples.length ? packet.sequence <= this.lastSequence : performance.now() - this.lastPush < 1000) return;
    await invoke("push_native_audio_output", { request: { playback_id: this.id, sequence: this.outputSequence++, sample_rate: packet.sample_rate, channels: packet.channels, samples: packet.samples.map(value => Math.max(-32768, Math.min(32767, Math.round(value * this.gain)))) } });
    this.lastPush = performance.now();
    if (packet.samples.length) this.lastSequence = packet.sequence;
  }
  close() {
    if (this.closed) return;
    this.closed = true;
    const id = this.id; this.id = null;
    if (id) void invoke("close_native_audio_output", { playbackId: id }).catch(() => {});
  }
}

type AudioOperation = { operation: "start" | "read" | "stop"; audio_id: string };
type Owner = { id: string; player: AudioPlayback; cancelled: boolean; timer?: number };
// A manual mute survives automatic reconnection in the same viewer.
const muted = new Set<string>();
type Props = {
  autoPlayDevice?: string;
  nativeOutput?: boolean;
  ctunId: string;
  enabled: boolean;
  source?: "system" | "microphone";
  renderControls?: (controls: ReactNode) => ReactNode;
  onPhaseChange?: (phase: "off" | "starting" | "running") => void;
  controlRef?: MutableRefObject<{ toggle: () => void } | null>;
};
export function RemoteAudio(props: Props) { return <AudioSession key={`${props.ctunId}:${props.source ?? "system"}`} {...props} />; }
function AudioSession({ ctunId, enabled, autoPlayDevice, nativeOutput, source = "system", renderControls, onPhaseChange, controlRef }: Props) {
  useI18n();
  const [phase, setPhase] = useState<"off" | "starting" | "running">("off");
  const [volume, setVolume] = useState(0.8);
  const [outputs, setOutputs] = useState<AudioOutput[]>([]), [outputId, setOutputId] = useState("");
  const [error, setError] = useState("");
  const owner = useRef<Owner | null>(null);
  const live = useRef(true), permitted = useRef(enabled);
  const serial = useRef<Promise<unknown>>(Promise.resolve());
  const automatic = source === "system" && Boolean(autoPlayDevice);
  const retry = useRef<number | undefined>(undefined);
  const attempts = useRef(0);
  const cancelRetry = () => {
    if (retry.current !== undefined) window.clearTimeout(retry.current);
    retry.current = undefined;
  };
  permitted.current = enabled;
  const rpc = (operation: AudioOperation): Promise<AudioPacket> => {
    const requestId = crypto.randomUUID();
    const next = serial.current.catch(() => {}).then(async () => {
      if (operation.operation !== "stop" && (!live.current || !permitted.current || owner.current?.id !== operation.audio_id || owner.current.cancelled)) throw new Error("Audio session was stopped");
      const packet = await invoke<AudioPacket>("remote_ctun_audio", { request: { ctun_id: ctunId, request_id: requestId, source, ...operation } });
      if (packet.request_id !== requestId || packet.audio_id !== operation.audio_id || (packet.source ?? "system") !== source) throw new Error("Invalid remote audio response");
      return packet;
    });
    serial.current = next;
    return next;
  };
  const release = (item: Owner) => {
    if (item.cancelled) return;
    item.cancelled = true;
    if (item.timer !== undefined) window.clearTimeout(item.timer);
    item.player.close();
    if (owner.current === item) owner.current = null;
    // Stop is serialized after a pending Start and stays valid after unmount.
    void rpc({ operation: "stop", audio_id: item.id }).catch(() => {});
  };
  useEffect(() => {
    live.current = true;
    void invoke<AudioOutput[]>("list_native_audio_outputs").then(value => { if (live.current) setOutputs(value); }).catch(() => {});
    return () => { live.current = false; cancelRetry(); if (owner.current) release(owner.current); };
  }, [ctunId]);
  useEffect(() => {
    if (!enabled && owner.current) { release(owner.current); setPhase("off"); }
  }, [enabled]);
  const stop = () => {
    if (automatic && autoPlayDevice) muted.add(autoPlayDevice);
    cancelRetry();
    if (owner.current) release(owner.current);
    setPhase("off");
  };
  useEffect(() => {
    onPhaseChange?.(phase);
  }, [phase]);
  const startRef = useRef<() => Promise<void>>(async () => {});
  const stopRef = useRef<() => void>(() => {});
  stopRef.current = stop;
  useEffect(() => {
    if (!controlRef) return;
    controlRef.current = {
      toggle: () => {
        if (owner.current) stopRef.current();
        else void startRef.current();
      },
    };
    return () => { controlRef.current = null; };
  }, [controlRef]);
  const failed = (reason: unknown) => {
    setPhase("off");
    setError(localizeError(reason));
    if (!automatic || !permitted.current || attempts.current >= 4 ||
        /permission|denied|revok|expired|not granted/i.test(String(reason))) return;
    retry.current = window.setTimeout(() => {
      retry.current = undefined;
      if (autoPlayDevice && !muted.has(autoPlayDevice)) void startRef.current();
    }, 750 * 2 ** attempts.current++);
  };
  const start = async () => {
    if (!live.current || !permitted.current || owner.current) return;
    setError("");
    let item: Owner | null = null;
    try {
      cancelRetry();
      if (automatic && autoPlayDevice) muted.delete(autoPlayDevice);
      // The OS default device works even when WebKit requires a gesture
      // before it will resume a Web Audio context.
      const player: AudioPlayback = nativeOutput || outputId ? new NativePcmPlayback(outputId) : new PcmPlayback(new AudioContext({ latencyHint: "interactive" }));
      item = { id: crypto.randomUUID(), player, cancelled: false };
      owner.current = item; setPhase("starting"); player.volume(volume);
      await player.resume();
      if (!live.current || item.cancelled) return;
      const initial = await rpc({ operation: "start", audio_id: item.id });
      if (!live.current || item.cancelled) return;
      if (initial.state === "error" || initial.state === "unavailable" || initial.state === "stopped") throw new Error(initial.message || "Remote audio is unavailable");
      const active = item;
      const started = performance.now();
      if (nativeOutput && player instanceof NativePcmPlayback && source === "system") {
        setPhase(initial.state === "running" ? "running" : "starting");
        try {
          await player.stream(ctunId, active.id);
        } finally {
          if (!active.cancelled && performance.now() - started > 10000) attempts.current = 0;
        }
        if (active.cancelled || !live.current || owner.current !== active) return;
        // The peer finished the reply stream without negotiating continuous PCM.
      }
      const poll = async () => {
        if (!live.current || active.cancelled || !permitted.current) return;
        try {
          const packet = await rpc({ operation: "read", audio_id: active.id });
          if (!live.current || active.cancelled || owner.current !== active) return;
          if (packet.state === "error" || packet.state === "unavailable" || packet.state === "stopped") throw new Error(packet.message || "Remote audio stopped");
          await active.player.enqueue(packet);
          setPhase(packet.state === "starting" ? "starting" : "running");
          if (performance.now() - started > 10000) attempts.current = 0;
          active.timer = window.setTimeout(() => void poll(), packet.samples.length === 3840 ? 0 : packet.samples.length ? 10 : 25);
        } catch (reason) {
          if (!active.cancelled) { release(active); if (live.current) failed(reason); }
        }
      };
      void poll();
    } catch (reason) {
      const report = !item || !item.cancelled && owner.current === item;
      if (item) release(item);
      if (live.current && report) failed(reason);
    }
  };
  startRef.current = start;
  useEffect(() => {
    if (automatic && enabled && autoPlayDevice && !muted.has(autoPlayDevice)) {
      attempts.current = 0;
      void startRef.current();
    }
    return cancelRetry;
  }, [automatic, enabled, autoPlayDevice]);
  const controls = <div className="remote-audio" role="group" aria-label={source === "microphone" ? tr("远端麦克风", "Remote microphone") : tr("远端系统声音", "Remote system audio")}>
    <button type="button" className="outline" disabled={!enabled} aria-pressed={phase !== "off"} onClick={() => phase === "off" ? void start() : stop()}>
      {phase === "off" ? <VolumeX size={16} aria-hidden="true" /> : <Volume2 size={16} aria-hidden="true" />}
      {phase === "off" ? (source === "microphone" ? tr("收听远端麦克风", "Listen to remote microphone") : tr("播放远端声音", "Play remote audio")) : tr("停止声音", "Stop audio")}
    </button>
    <label>{tr("声音输出", "Audio output")}<select value={outputId} disabled={phase !== "off"} onChange={event => setOutputId(event.target.value)}><option value="">{tr("默认扬声器", "Default speakers")}</option>{outputs.map((output, index) => <option key={`${output.id}:${index}`} value={output.id}>{output.name}{output.virtual_loopback ? tr("（虚拟麦克风线路）", " (virtual microphone route)") : ""}</option>)}</select></label>
    {outputId && outputs.find(output => output.id === outputId)?.virtual_loopback && <p className="hint">{tr("请在接收声音的应用中选择此线路对应的麦克风输入。", "Choose this route’s matching microphone input in the receiving application.")}</p>}
    <label>{tr("音量", "Volume")}<input type="range" min="0" max="100" step="1" value={Math.round(volume * 100)} onChange={event => { const value = Number(event.target.value) / 100; setVolume(value); owner.current?.player.volume(value); }} /></label>
    <span className="hint" role="status">{!enabled ? (source === "microphone" ? tr("等待对方允许麦克风", "Waiting for microphone permission") : tr("等待对方允许系统声音", "Waiting for system audio permission")) : phase === "starting" ? tr("正在连接声音…", "Connecting audio…") : phase === "running" ? (source === "microphone" ? tr("正在收听远端麦克风", "Listening to remote microphone") : tr("正在播放远端系统声音", "Playing remote system audio")) : tr("声音已关闭", "Audio is off")}</span>
    {error && <p className="connection-error" role="alert">{error}</p>}
  </div>;
  return <>{renderControls ? renderControls(controls) : controls}</>;
}
