import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
const source = await readFile(new URL('./src/admin-session.ts', import.meta.url), 'utf8');
const compiled = ts.transpileModule(source, {compilerOptions:{target:ts.ScriptTarget.ES2020,module:ts.ModuleKind.ES2020}}).outputText;
const {scheduleSessionExpiry,MAX_SESSION_TIMER_DELAY} = await import('data:text/javascript;base64,'+Buffer.from(compiled).toString('base64'));
function fakeClock() {
 let now = Date.parse('2026-10-27T00:00:00Z');let next=1;const pending=new Map();const delays=[];
 return {now:()=>now,schedule(callback,delay){assert.ok(delay>=0&&delay<=2_147_483_647);delays.push(delay);const id=next++;pending.set(id,{callback,at:now+delay});return id;},cancel:id=>pending.delete(id),advance(ms){now+=ms;for(const [id,timer] of [...pending])if(timer.at<=now){pending.delete(id);timer.callback();}},pending,delays};
}
{
 const clock=fakeClock();let expired=0;const duration=30*86400_000;
 scheduleSessionExpiry(new Date(clock.now()+duration).toISOString(),()=>expired++,clock);
 assert.equal(expired,0);assert.deepEqual(clock.delays,[MAX_SESSION_TIMER_DELAY]);
 clock.advance(MAX_SESSION_TIMER_DELAY);assert.equal(expired,0);assert.equal(clock.pending.size,1);
 assert.equal(clock.delays[1],duration-MAX_SESSION_TIMER_DELAY);
 clock.advance(duration-MAX_SESSION_TIMER_DELAY-1);assert.equal(expired,0);
 clock.advance(1);assert.equal(expired,1);assert.equal(clock.pending.size,0);
}
{
 const clock=fakeClock();let expired=0;
 scheduleSessionExpiry(new Date(clock.now()+1000).toISOString(),()=>expired++,clock);
 clock.advance(999);assert.equal(expired,0);clock.advance(1);assert.equal(expired,1);
}
{
 const clock=fakeClock();let expired=0;
 const cancel=scheduleSessionExpiry(new Date(clock.now()+1000).toISOString(),()=>expired++,clock);
 const stale=[...clock.pending.values()][0].callback;cancel();cancel();clock.advance(1001);stale();
 assert.equal(expired,0);assert.equal(clock.pending.size,0);
}
for(const value of ['invalid-date','2026-10-26T00:00:00Z']) {
 const clock=fakeClock();let expired=0;scheduleSessionExpiry(value,()=>expired++,clock);
 assert.equal(expired,1);assert.equal(clock.pending.size,0);
}
console.log('Admin session expiry checks passed: 30-day rearming, real expiry, cleanup, invalid dates');
