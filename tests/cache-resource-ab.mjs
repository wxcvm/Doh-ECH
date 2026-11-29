import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';

const baselinePath=process.argv[2];
assert.ok(baselinePath,'pass the verified baseline Worker source');
const baseline=(await import(pathToFileURL(resolve(baselinePath)).href)).default;
const candidate=(await import('../_worker.js')).default;
const name=value=>Buffer.concat([...value.split('.').map(x=>Buffer.concat([Buffer.from([x.length]),Buffer.from(x)])),Buffer.from([0])]);
function query(host,type,id){
  const h=Buffer.alloc(12);h.writeUInt16BE(id,0);h.writeUInt16BE(0x0100,2);h.writeUInt16BE(1,4);
  const q=Buffer.alloc(4);q.writeUInt16BE(type,0);q.writeUInt16BE(1,2);
  return Buffer.concat([h,name(host),q]);
}
function rr(owner,type,ttl,data){
  const h=Buffer.alloc(10);h.writeUInt16BE(type,0);h.writeUInt16BE(1,2);h.writeUInt32BE(ttl,4);h.writeUInt16BE(data.length,8);
  return Buffer.concat([owner,h,data]);
}
function answer(body){
  const p=Buffer.from(body),type=p.readUInt16BE(p.length-4);
  assert.equal(p.readUInt16BE(10),0,'fixture uses plain DNS without ECS');
  p.writeUInt16BE(0x8180,2);
  if(type===1){
    p.writeUInt16BE(1,6);
    return Buffer.concat([p,rr(Buffer.from([0xc0,0x0c]),1,60,Buffer.from([192,0,2,1]))]);
  }
  const fields=Buffer.alloc(20);fields.writeUInt32BE(30,16);
  p.writeUInt16BE(1,8);
  return Buffer.concat([p,rr(name('example.cn'),6,60,Buffer.concat([name('ns.example.cn'),name('hostmaster.example.cn'),fields]))]);
}
async function measure(worker){
  let calls=0;
  globalThis.caches={default:{async match(){return undefined},async put(){}}};
  globalThis.fetch=async(input,init)=>{
    assert.ok(['dns.alidns.com','doh.pub'].includes(new URL(String(input)).hostname));
    assert.equal(init.method,'POST');calls++;
    return new Response(answer(init.body),{headers:{'Content-Type':'application/dns-message'}});
  };
  const counts={};
  const ctx={waitUntil(p){Promise.resolve(p).catch(()=>{})}};
  for(const type of [1,28,65]){
    const first=calls;let cold=0;
    for(let i=0;i<10;i++){
      const id=100+i;
      const response=await worker.fetch(new Request('https://resolver.example/ech?enhance=balanced&cnEcs=off',{
        method:'POST',headers:{'Content-Type':'application/dns-message'},body:query('resource-ab.example.cn',type,id)}),{},ctx);
      const p=Buffer.from(await response.arrayBuffer());
      assert.equal(response.status,200);assert.equal(p.readUInt16BE(0),id);
      assert.equal(p.readUInt16BE(2)&15,0);
      assert.equal(p.readUInt16BE(6),type===1?1:0);
      assert.equal(p.readUInt16BE(8),type===1?0:1);
      if(i===0)cold=calls-first;
    }
    counts[type]={queries:10,coldFetches:cold,totalFetches:calls-first,repeatFetches:calls-first-cold};
  }
  return counts;
}
const realFetch=globalThis.fetch, realCaches=globalThis.caches, realNow=Date.now, now=realNow();
try{
  Date.now=()=>now;
  const old=await measure(baseline), next=await measure(candidate);
  console.log(JSON.stringify({scope:'offline same-workload mocked upstream fetch counts; not Cloudflare billing',baseline:old,candidate:next},null,2));
  assert.equal(next[1].totalFetches,old[1].totalFetches,'positive A must not increase fetches');
  for(const type of [28,65]){
    assert.ok(old[type].repeatFetches>0,'baseline repeated NODATA should contact upstream');
    assert.equal(next[type].repeatFetches,0,'valid negative cache hits must not contact upstream');
    assert.equal(next[type].coldFetches,old[type].coldFetches,'first negative query should preserve resolver race');
  }
} finally {globalThis.fetch=realFetch;globalThis.caches=realCaches;Date.now=realNow;}
