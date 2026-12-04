import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
const source = readFileSync(new URL('../_worker.js', import.meta.url), 'utf8');
function section(a,b) {
    const start=source.indexOf(a),end=source.indexOf(b,start+a.length);
    assert.ok(start>=0 && end>start);
    return source.slice(start,end);
}
function harness(fetchImpl = globalThis.fetch) {
    const runtimeMetrics={upstreams:{}},upstreamHealth=new Map();
    const ctx={runtimeMetrics,upstreamHealth,BALANCED_CN_WIRE:[],AbortController,Date,Promise,Map,Set,setTimeout,clearTimeout,fetch:fetchImpl};
    const race=section('function raceUpstreams(', 'function preferredDnsAnswer(');
    const timed=section('async function fetchWithTimeout(', '/**');
    return {...runInNewContext(race+'\n'+timed+'\n({raceUpstreams,fetchWithTimeout})',ctx),runtimeMetrics,upstreamHealth};
}
test('preferred winner cancels only outstanding work without health penalty', async()=>{
    const {raceUpstreams,runtimeMetrics,upstreamHealth}=harness();
    let aborted=false;
    const result=await raceUpstreams(['slow','fast'],'wire',(url,signal)=>{
        if(url==='fast')return Promise.resolve('winner');
        return new Promise((resolve,reject)=>signal.addEventListener('abort',()=>{
            aborted=true; reject(new Error('canceled'));
        },{once:true}));
    },()=>true);
    assert.equal(result,'winner');
    assert.equal(aborted,true);
    assert.equal(runtimeMetrics.upstreams['wire:slow'].failed,0);
    assert.equal(upstreamHealth.has('wire:slow'),false);
    assert.equal(runtimeMetrics.upstreams['wire:fast'].valid,1);
});
test('duplicate endpoints are attempted only once and real failures counted',async()=>{
    const {raceUpstreams,runtimeMetrics}=harness();let calls=0;
    await assert.rejects(raceUpstreams(['bad','bad'],'json',async()=>{calls++;throw Error('real failure');},()=>true));
    assert.equal(calls,1);
    assert.equal(runtimeMetrics.upstreams['json:bad'].failed,1);
});
test('nonpreferred result remains available if all other resolvers fail',async()=>{
    const {raceUpstreams}=harness();
    const result=await raceUpstreams(['fallback','bad'],'wire',async url=>{
        if(url==='bad')throw Error('real failure');
        return 'usable fallback';
    },()=>false);
    assert.equal(result,'usable fallback');
});
test('parent cancellation reaches fetch and body consumption',async()=>{
    const parent=new AbortController();let signal, ready;
    const reading=new Promise(resolve=>{ready=resolve;});
    const {fetchWithTimeout}=harness(async(_url,init)=>{
        signal=init.signal;
        return {read:()=>new Promise((resolve,reject)=>{
            if(signal.aborted){reject(Error('body canceled'));return;}
            signal.addEventListener('abort',()=>reject(Error('body canceled')),{once:true});
            ready();
        })};
    });
    const promise=fetchWithTimeout('https://example.test',{signal:parent.signal},2000,res=>res.read());
    const rejected=assert.rejects(promise,/body canceled/);
    await Promise.race([reading,rejected]);
    parent.abort();
    await rejected;
    assert.equal(signal.aborted,true);
});

function coalescingHarness() {
    const pending=new Map(),cache=new Map();
    const wait=runInNewContext(section('async function waitForBalancedCache(', 'async function forwardBalancedCore(')+'\nwaitForBalancedCache',{
        balancedPending:pending,
        balancedCacheRead:(cache,key,id)=>cache.has(key)?{value:cache.get(key),id}:null,
    });
    return {pending,cache,wait};
}
test('coalescing reuses an exact-key result arriving after original 50ms window',async()=>{
    const {pending,cache,wait}=coalescingHarness();
    pending.set('intl|exact',1);let elapsed=0;
    const hit=await wait(cache,'exact',42,'intl|exact',async ms=>{
        elapsed+=ms;
        if(elapsed>=60)cache.set('exact','answer');
    });
    assert.equal(elapsed,60);
    assert.equal(hit.value,'answer');
    assert.equal(hit.id,42);
});
test('coalescing bounds a miss to 150ms and never reuses another key',async()=>{
    const {pending,cache,wait}=coalescingHarness();
    pending.set('cn|exact',1);cache.set('other','different ECS or query');
    let elapsed=0;
    assert.equal(await wait(cache,'exact',42,'cn|exact',async ms=>{elapsed+=ms;}),null);
    assert.equal(elapsed,150);
});
test('coalescing stops early after the last pending attempt finishes without cache',async()=>{
    const {pending,cache,wait}=coalescingHarness();
    pending.set('intl|exact',1);let elapsed=0;
    assert.equal(await wait(cache,'exact',42,'intl|exact',async ms=>{
        elapsed+=ms;pending.delete('intl|exact');
    }),null);
    assert.equal(elapsed,10);
});
