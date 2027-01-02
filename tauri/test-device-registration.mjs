import assert from "node:assert/strict";
import { build } from "esbuild";
import { fileURLToPath } from "node:url";

const { outputFiles } = await build({
  entryPoints: [fileURLToPath(new URL("./src/features/ensureDevice.ts", import.meta.url))],
  format: "esm", write: false,
});
const { ensureDeviceUntilReady } = await import("data:text/javascript;base64," + Buffer.from(outputFiles[0].contents).toString("base64"));
const timers = new Map();
let handle = 0;
globalThis.window = Object.assign(new EventTarget(), {
  setTimeout(fn, delay) { timers.set(++handle, { fn, delay }); return handle; },
  clearTimeout(id) { timers.delete(id); },
});
const wake = name => window.dispatchEvent(new Event(name));
const flush = () => new Promise(done => setImmediate(done));
let calls = 0, ready = 0;
const stop = ensureDeviceUntilReady(async () => {
  if (++calls < 3) throw Error("502");
}, () => ready++, err => err.message === "502", assert.fail);
wake("focus");
await flush();
assert.equal(calls, 1);
assert.equal(timers.size, 1);
assert.equal(timers.get(handle).delay, 2000);
timers.get(handle).fn();
await flush();
assert.equal(timers.get(handle).delay, 4000);
wake("online");
await flush();
wake("focus");
assert.equal(calls, 3);
assert.equal(ready, 1);
assert.equal(timers.size, 0);
stop();

let finish;
const cancel = ensureDeviceUntilReady(() => new Promise(done => { finish = done; }),
  () => ready++, () => false, assert.fail);
cancel();
finish();
await flush();
assert.equal(ready, 1, "a previous login must not refresh the current account");
let errors = 0;
ensureDeviceUntilReady(async () => { throw Error("denied"); }, assert.fail, () => false, () => errors++);
await flush();
wake("focus");
await flush();
assert.equal(errors, 1);
assert.equal(timers.size, 0);
console.log("Device registration retry, account change and cleanup checks passed");

const settings = await build({
  entryPoints: [fileURLToPath(new URL("./src/features/connectionMethods.ts", import.meta.url))],
  format: "esm", write: false,
});
const { watchConnectionSettings, CONNECTION_SETTINGS_CHANGED } =
  await import("data:text/javascript;base64," + Buffer.from(settings.outputFiles[0].contents).toString("base64"));
let tick;
window.setInterval = (callback, delay) => {
  assert.equal(delay, 5000);
  tick = callback;
  return 1;
};
window.clearInterval = () => { tick = undefined; };
let reads = 0, applied = 0, release;
const stopRefresh = watchConnectionSettings(async current => {
  reads++;
  await new Promise(resolve => { release = resolve; });
  if (current()) applied++;
});
for (let i = 0; i < 120; ++i) void tick();
assert.equal(reads, 1, "slow server must not queue timer reads");
release();
await flush();
assert.equal(applied, 1, "timer ticks must not invalidate a slow response");
void tick();
for (let i = 0; i < 10; ++i) wake(CONNECTION_SETTINGS_CHANGED);
assert.equal(reads, 2);
release();
await flush();
assert.equal(applied, 1, "discard a response superseded by a settings change");
assert.equal(reads, 3, "coalesce settings changes into a single follow-up");
wake(CONNECTION_SETTINGS_CHANGED);
stopRefresh();
release();
await flush();
wake(CONNECTION_SETTINGS_CHANGED);
assert.equal(reads, 3);
assert.equal(applied, 1);
assert.equal(tick, undefined);
console.log("Slow access polling, coalesced invalidation and cleanup checks passed");
