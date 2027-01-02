// Run with PLAYWRIGHT_PATH pointing to a local Playwright install, and FFmpeg in PATH.
import { readFileSync } from 'node:fs';
import { build } from 'esbuild';
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { strict as assert } from 'node:assert';
const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT_PATH || 'playwright');
const { outputFiles } = await build({
  entryPoints: ['tauri/src/features/desktopStream.ts'], bundle: true, write: false,
  format: 'iife', globalName: 'streamTest',
  plugins: [{ name: 'ipc', setup(builder) {
    builder.onResolve({ filter: /^@tauri-apps\/api\/core$/ }, () => ({ path: 'ipc', namespace: 'mock' }));
    builder.onLoad({ filter: /.*/, namespace: 'mock' }, () => ({ contents: `
      export class Channel {}
      export function invoke(command, args) {
        if (command === "stream_desktop") {
          window.receive = args.channel.onmessage;
          return new Promise(() => {});
        }
        window.acks.push(args.frames);
        return Promise.resolve();
      }` }));
  } }],
});
// An optional raw Annex B probe recording tests the real native encoder,
 // including streams with no access unit delimiters (Apple and Android).
const fixture = process.argv[2];
const sample = fixture ? readFileSync(fixture) : execFileSync('ffmpeg', ['-loglevel','error','-f','lavfi','-i','testsrc=size=1920x1080:rate=144,format=yuv420p',
  '-frames:v','144','-c:v','libx264','-preset','ultrafast','-tune','zerolatency','-level:v','5.2',
  '-bf','0','-bsf:v','h264_metadata=aud=insert','-f','h264','pipe:1'], { maxBuffer: 32*1024*1024 });
const packets = JSON.parse(execFileSync('ffprobe', [
  '-v','error','-f','h264','-show_packets','-show_entries','packet=pos,size','-of','json','pipe:0'
], { input: sample })).packets;
const units = packets.slice(0,144).map(({pos,size}) => sample.subarray(Number(pos),Number(pos)+Number(size)).toString('base64'));
assert.equal(units.length,144);
const browser=await chromium.launch({channel:process.env.CHROME_CHANNEL || 'chrome'});
try {
  const page=await browser.newPage();
  page.on("console",message=>console.log(message.text()));
  await page.route('http://localhost/**', route=>route.fulfill({contentType:'text/html',body:'<canvas></canvas>'}));
  await page.goto('http://localhost/');
  await page.addScriptTag({content:outputFiles[0].text});
  const result=await page.evaluate(async units=>{
    window.acks=[];
    const current=document.querySelector('canvas');
    let fallback=false, draws=0, decoded=0, size, decoder;
    const ctx=current.getContext('2d'), draw=ctx.drawImage.bind(ctx);
    ctx.drawImage=(...args)=>{draws++; draw(...args)};
    const Native=VideoDecoder;
    window.VideoDecoder=class extends Native {
      constructor(init){super({...init,error:e=>{console.error(String(e));init.error(e)},output:frame=>{decoded++;init.output(frame)}});decoder=this}
    };
    const stop=streamTest.startDesktopStream('test',{fps:144,width:1920,height:1080,display:0,quality:70},
      {current},frame=>{size=[frame.width,frame.height]},()=>{},()=>{fallback=true});
    const start=performance.now();
    for(const [i,unit] of units.entries()) {
      const raw=Uint8Array.from(atob(unit),c=>c.charCodeAt(0));
      const packet=new Uint8Array(raw.length+5);
      packet.set([2,7,128,4,56]);packet.set(raw,5);
      while (i >= (window.acks.at(-1) ?? 0) + 6 && !fallback && performance.now()-start<4000) {
        await new Promise(r=>setTimeout(r,2));
      }
      window.receive(packet.buffer);
      await new Promise(r=>setTimeout(r,Math.max(0,start+(i+1)*1000/144-performance.now())));
    }
    const elapsed=performance.now()-start;
    const beforeFlush=decoded;
    if (!fallback) await decoder.flush();
    await new Promise(r=>setTimeout(r,250));
    stop();
    return {fallback,draws,decoded,beforeFlush,elapsed,size,lastAck:window.acks.at(-2),stopped:window.acks.at(-1)===null};
  },units);
  console.log(result);
  assert.equal(result.fallback,false);
  assert.deepEqual(result.size,[1920,1080]);
  assert.equal(result.decoded,144);
  assert.ok(result.lastAck >= 142);
  assert.ok(result.draws>0 && result.draws<=144 && result.stopped);
} finally {await browser.close()}
