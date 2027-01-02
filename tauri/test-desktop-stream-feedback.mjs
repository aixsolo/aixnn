#!/usr/bin/env node
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import { webcrypto } from 'node:crypto';
import { runInNewContext } from 'node:vm';

const { outputFiles } = await build({
  entryPoints: ['tauri/src/features/desktopStream.ts'], bundle: true, write: false,
  platform: 'node', format: 'cjs', external: ['@tauri-apps/api/core'],
});

function viewer(fps, retryAfter = 10000, hidden = false) {
  const calls = [], failures = [], statuses = [], decoded = [], painted = [];
  const pictures = [], pendingOutput = [];
  let now = 0, stats, tick, timer, stream, reject, draws = 0, closed = 0;
  const core = {
    Channel: class {},
    invoke(method, data) {
      if (method === 'stream_desktop') {
        stream = data;
        return new Promise((_, fail) => { reject = fail; });
      }
      assert.equal(method, 'desktop_feedback');
      calls.push(data);
      return Promise.resolve();
    },
  };
  const module = { exports: {} };
  runInNewContext(outputFiles[0].text, {
    module, require: () => core, crypto: webcrypto, atob,
    window: { setTimeout: fn => { timer = fn; return 1; }, clearTimeout: () => { timer = undefined; }, setInterval: fn => { stats = fn; }, clearInterval: () => { stats = undefined; } },
    performance: { now: () => now }, document: { visibilityState: hidden ? 'hidden' : 'visible' },
    requestAnimationFrame: fn => { tick = fn; return 1; },
    cancelAnimationFrame: () => { tick = undefined; },
    VideoDecoder: class {
      constructor({ output }) { this.output = output; this.decodeQueueSize = 0; }
      configure(opts) { assert.equal(opts.codec, 'avc1.640034'); }
      decode(chunk) {
        const id = chunk.data.at(-1);
        decoded.push(id);
        const send = () => this.output({ id, close() { closed++; } });
        if (hidden) pendingOutput.push(send);
        else send();
      }
      close() { this.state = 'closed'; }
    },
    EncodedVideoChunk: class { constructor({data}) { this.data = data; } },
  });
  const canvas = { current: { getContext: () => ({ drawImage(frame) { draws++; painted.push(frame.id); } }) } };
  const stop = module.exports.startDesktopStream('test', { display: 0, fps, width: 1920, height: 1080, quality: 70 },
    canvas, () => {}, status => statuses.push(status), retry => failures.push(retry), retryAfter, () => pictures.push(draws));
  assert.equal(stream.options.fps, fps);
  const packet = Uint8Array.of(2, 7, 128, 4, 56, 0, 0, 1, 103, 100, 0, 52, 0, 0, 1, 101);
  function play(seconds, paint) {
    for (let i = 1; i <= fps * seconds; i++) {
      now = i * 1000 / fps;
      stream.channel.onmessage(packet.buffer);
      if (paint && Math.floor(i * 60 / fps) !== Math.floor((i - 1) * 60 / fps)) tick();
      if (!(i % fps)) stats();
    }
  }
  function second(frames, burst = false) {
    for (let i = 0; i < frames; i++) {
      stream.channel.onmessage(packet.buffer);
      if (!burst || i === frames - 1) tick();
    }
    now += 1000;
    stats();
  }
  function mixed() {
    for (let i = 0; i < 6; i++) {
      const unit = new Uint8Array([512, 1024, 4097, 6138, 6139, 8192][i]);
      unit.set(packet);
      unit[unit.length - 1] = i;
      stream.channel.onmessage(i >= 1 && i <= 3 ? Buffer.from(unit).toString("base64") : unit.buffer);
    }
    tick();
  }
  function refresh(...frames) {
    for (const id of frames) {
      const unit = packet.slice();
      unit[unit.length - 1] = id;
      stream.channel.onmessage(unit.buffer);
    }
    const scheduled = timer;
    timer = undefined;
    scheduled?.();
    const pending = tick;
    tick = undefined;
    pending?.();
  }
  return { calls, failures, statuses, play, second, stop, reject, mixed, refresh, painted, decoded, pictures, pendingOutput, counts: () => [draws, closed] };
}

const paired = viewer(60);
paired.refresh(1, 2);
assert.deepEqual(paired.painted, [1]);
paired.refresh();
assert.deepEqual(paired.painted, [1, 2]);
paired.refresh(3, 4);
paired.refresh(5);
paired.refresh();
assert.deepEqual(paired.painted, [1, 2, 3, 5], 'never replay a superseded frame');
paired.refresh(6, 7);
paired.stop();
paired.refresh();
assert.deepEqual(paired.counts(), [5, 7], 'stop closes the reserved picture');

for (const fps of [30, 60, 144]) {
  const hidden = viewer(fps, 10000, true);
  hidden.refresh(1, 2);
  assert.deepEqual(hidden.pictures, [], 'packet headers and decoder input are not pictures');
  hidden.pendingOutput.shift()();
  assert.deepEqual(hidden.pictures, [1], 'first canvas draw signals readiness without an animation tick');
  hidden.stop();
  hidden.pendingOutput.shift()();
  assert.deepEqual(hidden.counts(), [1, 2], 'close a late frame without painting it');
  assert.deepEqual(hidden.pictures, [1]);

  // A static NVENC source sends only occasional repeats. It must not
  // trigger slow-stream recovery, even across several watchdog windows.
  const idle = viewer(fps);
  for (let i = 0; i < 30; i++) idle.second(fps === 144 ? 16 : 15);
  idle.second(fps);
  assert.deepEqual(idle.failures, []);
  assert.equal(idle.statuses.at(-1), 'H.264 ↓' + fps + ' · ' + fps + ' FPS');
  idle.stop();

  const v = viewer(fps);
  v.play(60, true);
  const drawn = Math.min(fps, 60);
  assert.deepEqual(v.counts(), [60 * drawn, 60 * fps]);
  assert.deepEqual(v.calls.filter(c => c.drawnFps != null).map(c => c.drawnFps), Array(12).fill(drawn));
  assert.equal(v.calls.at(-1).frames, 60 * fps);
  assert.equal(v.statuses.at(-1), 'H.264 ↓' + fps + ' · ' + drawn + ' FPS');
  v.stop();
  v.reject('Preview unavailable');
  await Promise.resolve();
  assert.equal(v.calls.at(-1).frames, null);
  assert.deepEqual(v.failures, []);
}
const frozen = viewer(60);
frozen.play(3, false);
assert.deepEqual(frozen.failures, [true]);
assert.equal(frozen.calls.at(-1).frames, null);
for (const [reason, retry] of [['Direct desktop unavailable', false], ['Preview unavailable', true]]) {
  const v = viewer(60);
  v.reject(reason);
  await Promise.resolve();
  assert.deepEqual(v.failures, [retry]);
}
console.log('Desktop stream simulation passed at 30/60/144 FPS including stalled rendering, cancellation and retry decisions');

// A slow fallback can still deliver pictures. A healthy interval cancels
// the timer. Repeated failures respect the caller's longer recovery period.
for (const seconds of [10, 20, 40]) {
  const v = viewer(60, seconds * 1000);
  for (let i = 0; i < seconds - 1; i++) v.second(2);
  v.second(60);
  for (let i = 0; i < seconds - 1; i++) v.second(2);
  assert.deepEqual(v.failures, []);
  v.second(2);
  assert.deepEqual(v.failures, [true]);
  assert.equal(v.calls.at(-1).frames, null);
}
const burst = viewer(60);
burst.second(60, true);
assert.deepEqual(burst.counts(), [2, 60], 'paint the first and newest frames, release all frames');
const mixed = viewer(60);
mixed.mixed();
assert.deepEqual(mixed.decoded, [0, 1, 2, 3, 4, 5]);
assert.deepEqual(mixed.painted, [0, 5]);
assert.deepEqual(mixed.counts(), [2, 6]);
assert.deepEqual(mixed.failures, []);
mixed.stop();
assert.equal(burst.statuses.at(-1), 'H.264 ↓60 · 1 FPS', 'count only one update per display tick');
burst.stop();
console.log('Slow-stream recovery, retry timing and burst accounting passed');

const missing = viewer(60);
for (let i = 0; i < 18; i++) missing.second(0);
assert.deepEqual(missing.failures, []);
missing.second(0);
assert.deepEqual(missing.failures, [true]);
missing.reject('Preview unavailable');
await Promise.resolve();
assert.deepEqual(missing.failures, [true], 'ignore late stream termination');
const delayed = viewer(60);
for (let i = 0; i < 16; i++) delayed.second(0);
delayed.second(60);
assert.deepEqual(delayed.failures, [], 'allow a slow initial keyframe without recycling the stream');
assert.ok(delayed.counts()[0] > 0);
delayed.stop();
const stalled = viewer(60);
stalled.play(2, true);
stalled.second(0);
stalled.second(0);
assert.deepEqual(stalled.failures, []);
stalled.second(0);
assert.deepEqual(stalled.failures, [true]);

const recovery = await build({
  entryPoints: ['tauri/src/features/desktopRecovery.ts'], bundle: true, write: false,
  platform: 'node', format: 'cjs',
});
const mod = { exports: {} };
runInNewContext(recovery.outputFiles[0].text, { module: mod });
const { transientDesktopFailure, recoveryDelay } = mod.exports;
for (const error of ['Connection is closed', 'QUIC transport: closed', 'Device offline', 'Device information request timed out'])
  assert.equal(transientDesktopFailure(error), true);
for (const error of ['Control plane request failed (401)', 'Control plane request failed (403)', 'Control plane request failed (409)', 'reconnect_authorization_required', 'grant revoked', 'permission denied', 'approval timeout', 'expired', 'idle timeout', 'cancelled', 'unknown'])
  assert.equal(transientDesktopFailure(error), false);
for (const reason of ['Unable to reach the configured control plane', 'Control plane request failed (504)', 'device_not_ready', 'Target device is not ready. Open the target app and enable receiving connections.', '对方设备尚未就绪，请在被控端打开应用并开启接收连接。']) {
  assert.equal(transientDesktopFailure(reason), true);
  assert.equal(recoveryDelay(7, reason), 60000);
  assert.equal(recoveryDelay(14, reason), 120000);
  assert.equal(recoveryDelay(50, reason), 120000);
  assert.equal(transientDesktopFailure(reason + ' permission denied'), false);
}
for (const limit of ['Control plane request failed (429)', '控制平面请求失败（HTTP 429）', 'HTTP 429 Too Many Requests']) {
  assert.equal(recoveryDelay(0, limit), 60000);
  assert.equal(recoveryDelay(1, limit), 60000);
  assert.equal(recoveryDelay(2, limit), 60000, 'a first 429 after two transport failures must not wait four minutes');
  assert.equal(recoveryDelay(40, limit), 60000);
  assert.equal(recoveryDelay(10, limit + ' retry_after=166'), 166000);
  assert.equal(recoveryDelay(2, limit + ' retry_after=731'), 731000);
}
for (const error of ['HTTP 429 account denied', 'Primary device approval timeout', 'Device connection authorization expired',
  'Control plane request failed (429) retry_after=-1', 'Connection was declined', '已主动取消连接']) {
  assert.equal(recoveryDelay(1, error), undefined);
}
const budget = new mod.exports.DesktopRetryBudget();
for (let t = 0; t < 16; t++) {
  assert.equal(budget.availableAt('a', t, true), t);
  budget.record('a', t);
}
assert.equal(budget.availableAt('a', 100, true), 900000, 'flapping receiver');
assert.equal(budget.availableAt('b', 100, true), 100);
assert.equal(budget.availableAt('a', 100, false), 100, 'leave room for a manual retry');
budget.defer('a', 901000);
budget.defer('a', 500);
assert.equal(budget.availableAt('a', 100, false), 901000, 'manual retry respects Retry-After');
assert.equal(budget.availableAt('a', 901001, true), 901001);
assert.equal(recoveryDelay(0), 500);
assert.equal(recoveryDelay(7), undefined);
console.log('First-frame, presentation stall and bounded transport recovery tests passed');
const { shouldReplaceDesktopSession: replace } = mod.exports;
assert.equal(replace(1, 1000, 1200, 12000), false, 'one empty subscription is insufficient');
assert.equal(replace(2, 1000, 9800, 12000), false, 'healthy control plane');
assert.equal(replace(2, 9800, 1200, 12000), false, 'healthy video');
assert.equal(replace(4, 0, 1200, 12000), false, 'no previously working desktop');
assert.equal(replace(2, 1000, 1200, 12000), true, 'half-open session');

const { shouldAutoReconnectOnFocus: resumeOnFocus, FOCUS_RECONNECT_COOLDOWN_MS } = mod.exports;
const baseFocus = {
  disconnected: true,
  reconnecting: false,
  requiresAuthorization: false,
  manuallyCancelled: false,
  nonRetryable: false,
  rateLimited: false,
  budgetAvailableAt: 10000,
  lastFocusAttemptAt: 0,
  now: 10000,
};
assert.equal(resumeOnFocus(baseFocus), true, 'disconnected tab reconnects on window focus');
assert.equal(resumeOnFocus({ ...baseFocus, disconnected: false }), false, 'connected tab does not reconnect');
assert.equal(resumeOnFocus({ ...baseFocus, reconnecting: true }), false, 'already reconnecting');
assert.equal(resumeOnFocus({ ...baseFocus, requiresAuthorization: true }), false, 'preserve auth input');
assert.equal(resumeOnFocus({ ...baseFocus, manuallyCancelled: true }), false, 'respect manual cancel');
assert.equal(resumeOnFocus({ ...baseFocus, nonRetryable: true }), false, 'do not retry terminal error');
assert.equal(resumeOnFocus({ ...baseFocus, rateLimited: true }), false, 'respect 429 cooldown');
assert.equal(resumeOnFocus({ ...baseFocus, budgetAvailableAt: 10001 }), false, 'respect retry budget');
assert.equal(resumeOnFocus({ ...baseFocus, lastFocusAttemptAt: 10000 - FOCUS_RECONNECT_COOLDOWN_MS + 1 }), false, 'debounce duplicate focus events');
assert.equal(resumeOnFocus({ ...baseFocus, lastFocusAttemptAt: 10000 - FOCUS_RECONNECT_COOLDOWN_MS }), true, 'allow retry once focus cooldown elapses');
console.log('Focus auto-reconnect policy tests passed');
