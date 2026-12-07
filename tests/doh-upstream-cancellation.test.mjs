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
function harness(fetchImpl = globalThis.fetch, clock = Date) {
    const runtimeMetrics={upstreams:{}},upstreamHealth=new Map();
    const ctx={runtimeMetrics,upstreamHealth,BALANCED_CN_WIRE:[],AbortController,Date:clock,Promise,Map,Set,setTimeout,clearTimeout,fetch:fetchImpl};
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
test('expired resolver health is not carried into a new latency sample',async()=>{
    let now=100000;
    const {raceUpstreams,upstreamHealth}=harness(globalThis.fetch,{now:()=>now});
    upstreamHealth.set('wire:resolver',{latency:1800,failures:4,updated:now-60001});
    await raceUpstreams(['resolver'],'wire',async()=>{now+=20;return 'ok';},()=>true);
    const health=upstreamHealth.get('wire:resolver');
    assert.equal(health.latency,20);
    assert.equal(health.failures,0);
    assert.equal(health.updated,now);
});
test('fresh health preserves smoothing and a stale failure starts a new streak',async()=>{
    let now=100000;
    const {raceUpstreams,upstreamHealth}=harness(globalThis.fetch,{now:()=>now});
    upstreamHealth.set('wire:resolver',{latency:100,failures:0,updated:now-100});
    await raceUpstreams(['resolver'],'wire',async()=>{now+=20;return 'ok';},()=>true);
    assert.equal(upstreamHealth.get('wire:resolver').latency,80);
    now+=60001;
    upstreamHealth.set('wire:resolver',{latency:1800,failures:4,updated:now-60001});
    await assert.rejects(raceUpstreams(['resolver'],'wire',async()=>{now+=10;throw Error('failed');},()=>true));
    assert.equal(upstreamHealth.get('wire:resolver').latency,10);
    assert.equal(upstreamHealth.get('wire:resolver').failures,1);
});
test('future health timestamps cannot poison sorting after a clock change',async()=>{
    let now=100000;
    const {raceUpstreams,upstreamHealth}=harness(globalThis.fetch,{now:()=>now});
    upstreamHealth.set('wire:future',{latency:1,failures:0,updated:now+1000});
    upstreamHealth.set('wire:fresh',{latency:50,failures:0,updated:now-10});
    const winner=await raceUpstreams(['future','fresh'],'wire',async url=>{now+=5;return url;},()=>true);
    assert.equal(winner,'fresh');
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

function echHarness() {
    let now=10000;
    const cacheMap=new Map(),shared=new Map(),calls=[];
    let reply=null,fail=false;
    const src=section('const echRetryAfter = new Map();','function parseSvcParamsFromData(');
    const api=runInNewContext(src+'\n({fetchRealEch,echRetryAfter,deferEchRetry})',{
        Date:{now:()=>now},Map,encodeURIComponent,cacheMap,ECH_CACHE_TTL:3600000,
        ecsPrefix:ip=>ip||'',
        readCache:async key=>shared.get(key)||null,
        writeCache:async()=>{},
        rememberCacheEntry:(key,entry)=>cacheMap.set(key,entry),
        queryUpstreamDNS:async (name,type,ip)=>{calls.push([name,type,ip]);if(fail)throw Error('transport');return reply;},
        parseHttpsRecord:()=>({ech:'test-key'}),
        upstreamAnswerTtl:data=>data.Answer[0].TTL,
    });
    return {...api,calls,cacheMap,shared,advance:ms=>{now+=ms;},setReply:value=>{reply=value;},setFail:value=>{fail=value;}};
}
test('ECH transport failure retries once per exact key after short cooldown',async()=>{
    const h=echHarness();
    assert.equal(await h.fetchRealEch('example.com','192.0.2.0/24'),null);
    assert.equal(await h.fetchRealEch('example.com','192.0.2.0/24'),null);
    assert.equal(h.calls.length,1);
    await h.fetchRealEch('example.com','198.51.100.0/24');
    assert.equal(h.calls.length,2);
    h.advance(2000);
    h.setReply({Answer:[{type:65,data:'ech',TTL:30}]});
    const result=await h.fetchRealEch('example.com','192.0.2.0/24');
    assert.equal(result.ech,'test-key');
    assert.equal(result.ttl,30);
    assert.equal(h.calls.length,3);
});
test('ECH positive cache takes precedence over failure backoff',async()=>{
    const h=echHarness();
    h.setFail(true);
    await h.fetchRealEch('cloudflare-ech.com','192.0.2.0/24');
    h.shared.set('https://dns-cache/ech-v3:cloudflare-ech.com:none',JSON.stringify({ech:'fresh-key',expire:40000}));
    const result=await h.fetchRealEch('cloudflare-ech.com','198.51.100.0/24');
    assert.equal(result.ech,'fresh-key');
    assert.equal(result.ttl,30);
    assert.equal(h.calls.length,1);
});
test('ECH cooldown map is bounded and does not store negative DNS answers',async()=>{
    const h=echHarness();
    for(let i=0;i<600;i++)h.deferEchRetry('key'+i);
    assert.equal(h.echRetryAfter.size,512);
    assert.equal(h.echRetryAfter.has('key0'),false);
    h.setReply({Status:0,Answer:[]});
    await h.fetchRealEch('no-ech.example','');
    await h.fetchRealEch('no-ech.example','');
    assert.equal(h.calls.length,2);
    assert.equal(h.cacheMap.size,0);
});
