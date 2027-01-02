import { strict as assert } from "node:assert";
import { build } from "esbuild";
import { runInNewContext } from "node:vm";

const { outputFiles } = await build({
  entryPoints: ["tauri/src/features/RemoteDesktopCanvas.tsx"],
  bundle: true, write: false, format: "iife", globalName: "desktop",
  plugins: [{ name: "mock-ui", setup(b) {
    b.onResolve({ filter: /.*/ }, a => a.kind !== "entry-point" ? { path: a.path, external: true } : undefined);
  } }],
});
let time = 0;
const timers = [];
const context = {
  require: () => ({}), performance: { now: () => time },
  setTimeout(fn, delay) { timers.push(() => { time += delay; fn(); }); },
};
runInNewContext(outputFiles[0].text, context);
const calls = [];
const queue = new context.desktop.DesktopInputQueue(async event => {
  calls.push({ time, event });
  time += 1; // model 1 ms native dispatch
}, () => ({ enabled: true, mouseAllowed: true, keyboardAllowed: true }), err => { throw err; });
const move = x => ({ pointer_move: { sequence: 0, x, y: 1 } });
const button = down => ({ pointer_button: { sequence: 0, button: "primary", down } });
async function drain() {
  for (let i = 0; i < 300; i++) {
    await new Promise(resolve => setImmediate(resolve));
    if (!timers.length) return;
    timers.shift()();
  }
  throw new Error("Input did not drain");
}
queue.push(move(0));
queue.push(button(true));
queue.push(button(false));
await drain();
assert.deepEqual(calls.map(c => c.time), [0, 1, 2], "no fixed sleep between click edges");
for (let i = 0; i < 150; i++) {
  queue.push(move(i));
  await drain();
}
assert.equal(calls.length, 153);
for (let i = 0; i + 120 < calls.length; i++) {
  assert.ok(calls[i + 120].time - calls[i].time >= 1000, "exceeded receiver's rate limit");
}
queue.push(button(true));
for (let i = 0; i < 500; i++) queue.push(move(i));
queue.push(button(false));
await drain();
assert.equal(calls.at(-2).event.pointer_move.x, 499);
assert.equal(calls.at(-1).event.pointer_button.down, false);
console.log("Click pacing, sustained motion, drag ordering and coalescing passed");

const scroll = vertical => ({ scroll: { sequence: 0, horizontal: 0, vertical } });
const sent = [], errors = [];
let resume;
const hold = new Promise(resolve => { resume = resolve; });
const paused = new context.desktop.DesktopInputQueue(async event => {
  sent.push(event);
  await hold;
}, () => ({ enabled: true, mouseAllowed: true, keyboardAllowed: true }), e => errors.push(e));
paused.push(button(true));
for (let i = 0; i < 500; i++) paused.push(scroll(2));
paused.push(scroll(-1));
paused.push(button(false));
resume();
await paused.whenIdle();
assert.deepEqual(sent.map(e => e.scroll?.vertical ?? e.pointer_button.down), [true, 1000, -1, false]);
sent.length = 0;
paused.push(button(true));
for (let i = 0; i < 65; i++) paused.push({ key: { sequence: 0, key_code: 5, down: true } });
await paused.whenIdle();
assert.deepEqual(sent.map(e => e.pointer_button.down), [true, false]);
assert.equal(errors.length, 0);
console.log("Wheel burst and silent queue overflow release passed");

// Staggered hover acknowledgements may arrive out of order. Keep at most two
// in flight, retain the newest unsent move and fence the next click.
const blocked = [], order = [];
const pipelined = new context.desktop.DesktopInputQueue(event => {
  order.push(event.pointer_move?.x ?? event.pointer_button.down);
  return new Promise(resolve => blocked.push(resolve));
}, () => ({ enabled: true, mouseAllowed: true, keyboardAllowed: true }), err => { throw err; });
for (let i = 1; i <= 10; i++) pipelined.push(move(i));
pipelined.push(button(true));
pipelined.push(move(11));
pipelined.push(button(false));
assert.deepEqual(order, [1, 2]);
let idle = false;
const complete = pipelined.whenIdle().then(() => { idle = true; });
blocked[1]();
await drain();
assert.deepEqual(order, [1, 2, 10]);
blocked[2]();
await drain();
assert.equal(idle, false);
assert.deepEqual(order, [1, 2, 10]);
blocked[0]();
await drain();
assert.deepEqual(order, [1, 2, 10, true]);
for (const index of [3, 4, 5]) {
  blocked[index]();
  await drain();
}
await complete;
assert.deepEqual(order, [1, 2, 10, true, 11, false]);
console.log("Bounded hover dispatch, reversed completion, click and drag barriers passed");

// A 24 ms round trip exceeds one 60 Hz tick. Waiting for every reply
// serially would throttle a stream of moves even though sends are ordered.
async function sustainedHover(Queue) {
  time = 0;
  let clock = 0;
  const outstanding = [], positions = [];
  let peak = 0;
  const q = new Queue(event => {
    positions.push(event.pointer_move.x);
    return new Promise(resolve => {
      outstanding.push({ at: clock + 24, resolve });
      peak = Math.max(peak, outstanding.length);
    });
  }, () => ({ enabled: true, mouseAllowed: true, keyboardAllowed: true }), err => { throw err; });
  async function advance(to) {
    while (outstanding.length && outstanding[0].at <= to) {
      const next = outstanding.shift();
      clock = time = next.at;
      next.resolve();
      await new Promise(resolve => setImmediate(resolve));
    }
    clock = time = to;
  }
  for (let i = 0; i < 1440; i++) {
    await advance(i * 1000 / 60);
    q.push(move(i));
  }
  await advance(25000);
  await q.whenIdle();
  return { count: positions.length, peak, last: positions.at(-1) };
}
assert.deepEqual(await sustainedHover(context.desktop.DesktopInputQueue), { count: 1440, peak: 2, last: 1439 });
console.log('60 Hz hover with 24 ms IPC latency passed');
