import assert from 'node:assert/strict';
import worker from '../_worker.js';

// Lightweight Cloudflare runtime mocks. Tests must not perform network requests.
const calls = [];
const cache = new Map();
let simulateBinaryOutage = false;
let binaryReplyOverride = null;
let domesticWireOutage = false;
const wireBodies = [];
let ecsReject = false;
let ecsMismatch = false;
let pendingRaceGate = null;
globalThis.caches = {
  default: {
    async match(key) { return cache.get(key instanceof Request ? key.url : String(key))?.clone() || undefined; },
    async put(key, response) { cache.set(key instanceof Request ? key.url : String(key), response.clone()); }
  }
};
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(String(input));
  calls.push(url.href);
  if (url.hostname === 'untrusted.invalid' || url.hostname === '127.0.0.1') {
    throw new Error('An untrusted subscription URL was fetched');
  }
  if (url.hostname === 'feeds.example') {
    return new Response('203.0.113.55\n', { headers: { 'Content-Type': 'text/plain' } });
  }
  if ((init.method || 'GET') === 'POST' && init.body) {
    const incoming=Buffer.from(Buffer.from(init.body));
    wireBodies.push({host:url.hostname,body:incoming});
    const hasInjected=incoming.subarray(-11).toString('hex').startsWith('00080007000118') || incoming.subarray(-15).toString('hex').startsWith('0008000b000238');
    if(ecsReject && hasInjected) return new Response('no ECS',{status:503});
    if(ecsMismatch && hasInjected) {const reply=Buffer.from(incoming);reply.writeUInt16BE(0x8180,2);reply[reply.length-1]^=1;return new Response(reply,{headers:{'Content-Type':'application/dns-message'}});}
    if (simulateBinaryOutage || (domesticWireOutage && ['dns.alidns.com','doh.pub'].includes(url.hostname))) return new Response('temporarily unavailable', { status: 503 });
    if (pendingRaceGate && incoming.includes(Buffer.from('pending-race'))) {
      const id=incoming.readUInt16BE(0);
      if(id===0x1234) {
        await pendingRaceGate.first;
        return new Response(addressReply(incoming,incoming.length,3,false),{headers:{'Content-Type':'application/dns-message'}});
      }
      if(id===0x9876) {
        pendingRaceGate.secondStarted();
        await pendingRaceGate.second;
        return new Response(addressReply(incoming,incoming.length),{headers:{'Content-Type':'application/dns-message'}});
      }
      throw new Error('Third equivalent request must reuse the pending positive cache');
    }
    if (binaryReplyOverride) {
      return new Response(binaryReplyOverride(Buffer.from(incoming)), {
        headers: { 'Content-Type': 'application/dns-message' }
      });
    }
    if (url.hostname === 'dns.alidns.com') {
      return new Response('not a DNS response', { headers: { 'Content-Type': 'text/html' } });
    }
    const reply = Buffer.from(incoming);
    if (reply.length < 12) throw new Error('Invalid test query');
    reply.writeUInt16BE(0x8180, 2);
    reply.writeUInt16BE(0, 6);
    reply.writeUInt16BE(0, 8);
    return new Response(reply, { headers: { 'Content-Type': 'application/dns-message' } });
  }
  if (url.searchParams.has('name') && url.searchParams.has('type')) {
    const name = url.searchParams.get('name');
    const type = Number(url.searchParams.get('type'));
    const error = url.hostname === 'dns.alidns.com' && name === 'github.com';
    if (name === 'alidns-object.example.cn' || name === 'ecs-rejected.example.cn' || name === 'wrong-question.example.cn') {
      const question = {name: name === 'wrong-question.example.cn' ? 'different.example.cn.' : name + '.', type};
      if (url.hostname === 'cloudflare-dns.com') throw new Error('Domestic DNS must not use foreign upstream');
      if (name === 'ecs-rejected.example.cn' && url.searchParams.has('edns_client_subnet')) {
        return Response.json({Status:2,Question:question});
      }
      // Only AliDNS succeeds, with its real single-object Question shape.
      if (url.hostname !== 'dns.alidns.com') return new Response('upstream failure',{status:503});
      return Response.json({Status:0,Question:question,Answer:[{name,type,TTL:50,data:'203.0.113.52'}]});
    }
    if (name === 'https-panel.example' && type === 65) {
      return Response.json({Status:0,Question:[{name:name+'.',type}],Answer:[
        {name,type,TTL:60,data:'0 svc.example.'},{name,type,TTL:40,data:'1 . alpn=h2,h3'}
      ]});
    }
    if (name === 'https-failure.example' && type === 65) return Response.json({Status:2,Question:[{name:name+'.',type}]});
    if (name === 'www.facebook.com' && type === 65) {
      return Response.json({ Status: 0, Question: [{ name: name + '.', type }],
        Answer: [{ name, type, TTL: 42, data: '1 . alpn=h2 ech=AAECAw==' }] });
    }
    if (name === 'owner.example' && type === 1) {
      const ecs = url.searchParams.get('edns_client_subnet');
      const ips = ecs === '192.0.2.0/24' ? ['104.16.1.1'] :
        ecs === '192.0.3.0/24' ? ['104.16.1.1','203.0.113.17'] : ['203.0.113.17'];
      return Response.json({ Status: 0, Question: [{ name: name + '.', type }],
        Answer: ips.map(data => ({ name, type, TTL: 20, data })) });
    }
    if (name === 'hedge-failure.example' && url.hostname !== 'cloudflare-dns.com') {
      return Response.json({ Status: 2, Question: [{ name: name + '.', type }] });
    }
    if (name === 'ttl.example' || name === 'zero.example' || name === 'missing.example.cn' || name === 'failure.example.cn') {
      const status = name === 'missing.example.cn' ? 3 : name === 'failure.example.cn' ? 2 : 0;
      return Response.json({ Status: status, Question: [{ name: name + '.', type }],
        Answer: status === 0 ? [{ name, type, TTL: name === 'zero.example' ? 0 : 12, data: '203.0.113.42' }] : [] });
    }
    if (name.startsWith('rfc3597-') && name.endsWith('.example') && type === 65) {
      // 10 octets: priority=1, root target, ech param with 3 octets.
      const hex='00010000050003010203';
      const invalid={
        'rfc3597-badhex.example':'0001000005000301020z',
        // TargetName label extends beyond the available RDATA.
        'rfc3597-badtarget.example':'00010300050003010203',
        // A complete ECH param followed by a dangling SvcParam key byte.
        'rfc3597-trailing.example':hex+'00',
        // ECH param declares four bytes but supplies only three.
        'rfc3597-shortparam.example':'00010000050004010203'
      };
      const encoded=invalid[name]||hex;
      const declared=name==='rfc3597-truncated.example' ? 11 : encoded.length/2;
      return Response.json({Status:0,Question:[{name:name+'.',type}],
        Answer:[{name,type,TTL:45,data:'\\# '+declared+' '+encoded}]});
    }
    if (name === 'ech-race.example' && type === 65) {
      return Response.json({ Status: 0, Question: [{ name: name + '.', type }],
        Answer: [{ name, type, TTL: 60, data: url.hostname === 'cloudflare-dns.com' ? '1 . alpn=h2 ech=AAECAw==' : '1 . alpn=h2' }] });
    }
    return Response.json({
      Status: error ? 2 : 0,
      Question: [{ name: name + '.', type }],
      Answer: error ? [] : (type === 1 || type === 28 ? [{ name, type, TTL: 300, data: type === 1 ? '203.0.113.17' : '2001:db8::17' }] : [])
    });
  }
  if (url.pathname.endsWith('.json')) return Response.json([]);
  return new Response('', { status: 200 });
};

const ctx = { waitUntil(promise) { Promise.resolve(promise).catch(() => {}); } };
const env = {};
function question(name = 'github.com', type = 1, { qclass = 1, ednsDo = false } = {}) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(0x1234, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  if (ednsDo) header.writeUInt16BE(1, 10);
  const labelBytes = [];
  for (const label of name.split('.')) labelBytes.push(Buffer.from([label.length]), Buffer.from(label));
  labelBytes.push(Buffer.from([0]));
  const qtail = Buffer.alloc(4);
  qtail.writeUInt16BE(type, 0);
  qtail.writeUInt16BE(qclass, 2);
  const opt = ednsDo
    ? Buffer.from([0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0])
    : Buffer.alloc(0);
  return Buffer.concat([header, ...labelBytes, qtail, opt]);
}
async function request(path, opts = {}, environment = env) {
  return worker.fetch(new Request('https://resolver.example' + path, opts), environment, ctx);
}

const noAuth = await request('/log');
assert.equal(noAuth.status, 404, 'log must be private by default');
const authenticated = await request('/log', { headers: { Authorization: 'Bearer testsecret' } }, { DOH_ADMIN_TOKEN: 'testsecret' });
assert.equal(authenticated.status, 200);

const wrongType = await request('/doh', {
  method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: question()
});
assert.equal(wrongType.status, 415);
const tooLarge = await request('/ech', {
  method: 'POST', headers: { 'Content-Type': 'application/dns-message' }, body: Buffer.alloc(65536)
});
assert.equal(tooLarge.status, 413);
assert.equal((await request('/doh?dns=not%2Fbase64')).status, 400);
assert.equal((await request('/doh?dns=AA')).status, 400);

const upstream = await request('/doh', {
  method: 'POST',
  headers: { 'Content-Type': 'application/dns-message' },
  body: question()
});
assert.equal(upstream.status, 200);
assert.equal(upstream.headers.get('Cache-Control'), 'no-store');
const wire = Buffer.from(await upstream.arrayBuffer());
assert.equal(wire.readUInt16BE(0), 0x1234, 'forwarded DNS transaction ID must match');

const resolved = await request('/api/query?domain=github.com&type=A');
assert.equal(resolved.status, 200);
const record = await resolved.json();
assert.ok(record.answers?.includes('203.0.113.17'), 'non-Cloudflare domain must retain upstream A answers: '+JSON.stringify({record,calls:calls.slice(-25),cacheKeys:Array.from(cache.keys()).slice(-20)}));

await request('/api/query?domain=example.net&type=A&sub=ip-https%3A%2F%2Funtrusted.invalid%2Flist');
assert.equal(calls.some(s => s.includes('untrusted.invalid')), false, 'SSRF URL must not be fetched');

const allowed = await request(
  '/api/query?domain=cloudflare.com&type=A&sub=ip-https%3A%2F%2Ffeeds.example%2Flist',
  {}, { DOH_ALLOWED_SUB_HOSTS: 'feeds.example' }
);
assert.equal(allowed.status, 200);
const preferred = await allowed.json();
assert.ok(preferred.answers.includes('203.0.113.55'), 'operator-allowlisted subscription should work');

const unsupported = await request('/ech', {
  method: 'POST',
  headers: { 'Content-Type': 'application/dns-message' },
  body: question('github.com', 1, { qclass: 3 })
});
assert.equal(unsupported.status, 200, 'non-IN DNS query should be forwarded');
assert.equal(Buffer.from(await unsupported.arrayBuffer()).readUInt16BE(0), 0x1234);

simulateBinaryOutage = true;
const failed = await request('/doh', {
  method: 'POST',
  headers: { 'Content-Type': 'application/dns-message' },
  body: question('example.net')
});
simulateBinaryOutage = false;
assert.equal(failed.status, 200);
const servfail = Buffer.from(await failed.arrayBuffer());
assert.equal(servfail.readUInt16BE(0), 0x1234, 'SERVFAIL must preserve transaction ID');
assert.equal(servfail.readUInt16BE(2) & 0x000f, 2, 'outage must return DNS SERVFAIL, not HTTP error bytes');
assert.equal(servfail.readUInt16BE(4), 1, 'SERVFAIL must preserve question count');

// EDNS/DNSSEC forwarding must retain valid section counts, including during outages.
const ednsQuery = question('example.net', 1, { ednsDo: true });
const ednsResponse = await request('/ech', {
  method: 'POST', headers: { 'Content-Type': 'application/dns-message' }, body: ednsQuery
});
const ednsWire = Buffer.from(await ednsResponse.arrayBuffer());
assert.equal(ednsWire.readUInt16BE(10), 1, 'valid upstream OPT must be preserved');
assert.deepEqual(ednsWire.subarray(12), ednsQuery.subarray(12));
simulateBinaryOutage = true;
for (const endpoint of ['/doh', '/ech']) {
  const response = await request(endpoint, {
    method: 'POST', headers: { 'Content-Type': 'application/dns-message' }, body: ednsQuery
  });
  const packet = Buffer.from(await response.arrayBuffer());
  assert.equal(packet.readUInt16BE(2) & 15, 2, 'EDNS outage must return SERVFAIL');
  assert.equal(packet.readUInt16BE(0), 0x1234);
  assert.equal(packet.readUInt16BE(4), 1);
  assert.equal(packet.readUInt16BE(10), 0);
  assert.equal(packet.length, question('example.net').length, 'no uncounted OPT bytes may follow question');
  assert.deepEqual(packet.subarray(12), question('example.net').subarray(12));
}
simulateBinaryOutage = false;

function answerPacket(query) {
  const headerAndQuestion = Buffer.from(query);
  headerAndQuestion.writeUInt16BE(0x8180, 2);
  headerAndQuestion.writeUInt16BE(1, 6);
  // Compressed owner name, A/IN, TTL 60, four-byte address.
  return Buffer.concat([headerAndQuestion, Buffer.from([
    0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 17
  ])]);
}
const forwardingOptions = {
  method: 'POST', headers: { 'Content-Type': 'application/dns-message' }, body: question('example.net')
};
binaryReplyOverride = answerPacket;
const validAnswer = Buffer.from(await (await request('/doh', forwardingOptions)).arrayBuffer());
assert.equal(validAnswer.readUInt16BE(6), 1, 'valid compressed answer must not be rejected');
assert.deepEqual(validAnswer.subarray(-4), Buffer.from([203, 0, 113, 17]));

const malformedReplies = [
  ['missing question', query => answerPacket(query).subarray(0, 12)],
  ['truncated RR', query => answerPacket(query).subarray(0, -1)],
  ['incorrect question count', query => {
    const packet = answerPacket(query); packet.writeUInt16BE(2, 4); return packet;
  }],
  ['mismatched name', query => {
    const packet = answerPacket(query); packet[13] = 120; return packet;
  }],
  ['mismatched type', query => {
    const packet = answerPacket(query); packet.writeUInt16BE(28, query.length - 4); return packet;
  }],
  ['mismatched class', query => {
    const packet = answerPacket(query); packet.writeUInt16BE(3, query.length - 2); return packet;
  }],
  ['mismatched transaction ID', query => {
    const packet = answerPacket(query); packet.writeUInt16BE(0x4321, 0); return packet;
  }],
  ['mismatched opcode', query => {
    const packet = answerPacket(query); packet.writeUInt16BE(0x8980, 2); return packet;
  }],
  ['compression loop', query => {
    const packet = answerPacket(query); packet[query.length + 1] = query.length; return packet;
  }],
  ['out-of-bounds pointer', query => {
    const packet = answerPacket(query); packet[query.length] = 255; packet[query.length + 1] = 255; return packet;
  }],
  ['unaccounted trailing bytes', query => Buffer.concat([answerPacket(query), Buffer.from([0])])]
];
for (const [description, makeReply] of malformedReplies) {
  binaryReplyOverride = makeReply;
  const response = await request('/doh', forwardingOptions);
  const packet = Buffer.from(await response.arrayBuffer());
  assert.equal(packet.readUInt16BE(2) & 15, 2, `${description} must be rejected with SERVFAIL`);
  assert.equal(packet.length, question('example.net').length, `${description}: fallback must have complete question`);
}
binaryReplyOverride = null;

// Upstream policy sync: test both JSON and binary DNS paths with no live network.
async function apiAnswer(domain, type, params = 'enhance=rule') {
  const response = await request('/api/query?domain=' + encodeURIComponent(domain) + '&type=' + type + '&' + params);
  assert.equal(response.status, 200, domain + ' ' + type);
  return response.json();
}
async function wireAnswer(domain, type, params = 'enhance=rule') {
  const response = await request('/ech?' + params, {
    method: 'POST', headers: { 'Content-Type': 'application/dns-message' }, body: question(domain, type)
  });
  assert.equal(response.status, 200);
  const packet = Buffer.from(await response.arrayBuffer());
  assert.equal(packet.readUInt16BE(2) & 15, 0, domain + ' DNS RCODE');
  return packet;
}
for (const name of ['mtalk.google.com', 'mobile-gtalk.l.google.com', 'alt7-mtalk.google.com']) {
  assert.deepEqual((await apiAnswer(name, 'A')).answers, ['203.0.113.17']);
  assert.deepEqual((await apiAnswer(name, 'AAAA')).answers, ['2001:db8::17']);
  assert.equal((await wireAnswer(name, 1)).readUInt16BE(6), 1);
  assert.equal((await wireAnswer(name, 28)).readUInt16BE(6), 1);
  const https = await apiAnswer(name, 'HTTPS');
  assert.deepEqual(https.ipv4hints, ['203.0.113.17']);
  assert.deepEqual(https.ipv6hints, ['2001:db8::17']);
}
for (const name of ['dl.google.com', 'music.youtube.com', 'robinfrontend-pa.googleapis.com', 'signaler-pa.googleapis.com']) {
  for (const mode of ['rule', 'full']) {
    assert.deepEqual((await apiAnswer(name, 'A', 'enhance=' + mode)).answers, ['203.0.113.17']);
    assert.deepEqual((await apiAnswer(name, 'AAAA', 'enhance=' + mode)).answers, []);
    assert.equal((await wireAnswer(name, 28, 'enhance=' + mode)).readUInt16BE(6), 0);
    const https = await apiAnswer(name, 'HTTPS', 'enhance=' + mode);
    assert.deepEqual(https.ipv4hints, ['203.0.113.17']);
    assert.equal(https.ipv6hints, undefined);
    assert.equal((await wireAnswer(name, 65, 'enhance=' + mode)).readUInt16BE(6), 1);
  }
  assert.deepEqual((await apiAnswer(name, 'AAAA', 'enhance=off')).answers, ['2001:db8::17']);
}
for (const name of ['google.co.jp', 'www.google.de', 'google.com.au']) {
  assert.deepEqual((await apiAnswer(name, 'A')).answers, []);
  assert.ok((await apiAnswer(name, 'AAAA')).answers.every(ip => ip.startsWith('2001:4860:')));
  assert.ok((await apiAnswer(name, 'AAAA')).answers.length > 0);
  assert.equal((await wireAnswer(name, 1)).readUInt16BE(6), 0);
}
const exact = await apiAnswer('dl.google.com', 'AAAA', 'enhance=rule&rules=' + encodeURIComponent('dl.google.com:2001:db8::99'));
assert.deepEqual(exact.answers, ['2001:db8::99'], 'exact user rule overrides equivalent wildcard');
const unmatched = await wireAnswer('unmatched.example', 65);
assert.equal(unmatched.readUInt16BE(6), 0, 'rule mode must not fabricate HTTPS for an unmatched name');
assert.deepEqual((await apiAnswer('cloudflare.com', 'AAAA', 'enhance=off&nocf6=false')).answers, ['2001:db8::17']);
assert.deepEqual((await apiAnswer('cloudflare.com', 'AAAA', 'enhance=off&nocf6=true')).answers, []);
assert.deepEqual((await apiAnswer('cloudflare.com', 'AAAA', 'enhance=off')).answers, []);
assert.deepEqual((await apiAnswer('cloudflare.com', 'HTTPS', 'enhance=off&nocf6=false')).ipv6hints, ['2001:db8::17']);
assert.equal((await apiAnswer('cloudflare.com', 'HTTPS', 'enhance=off&nocf6=true')).ipv6hints, undefined);
// Cache keys use canonical client subnet, resolver policy and selection mode.
const ecsCalls = name => calls.filter(c => new URL(c).searchParams.get('name') === name);
await apiAnswer('ecs.example', 'A', 'enhance=off&clientIp=192.0.2.123');
assert.equal(new URL(ecsCalls('ecs.example')[0]).searchParams.get('edns_client_subnet'), '192.0.2.0/24');
let count = ecsCalls('ecs.example').length;
await apiAnswer('ECS.EXAMPLE.', 'A', 'enhance=off&clientIp=192.0.2.222');
assert.equal(ecsCalls('ecs.example').length, count, 'same IPv4 prefix should hit cache');
await apiAnswer('ecs.example', 'A', 'enhance=off&clientIp=192.0.3.1');
assert.ok(ecsCalls('ecs.example').length > count, 'different subnet must not reuse result');
await apiAnswer('ecs6.example', 'A', 'enhance=off&clientIp=2001:db8:abcd:12ff::42');
assert.equal(new URL(ecsCalls('ecs6.example')[0]).searchParams.get('edns_client_subnet'), '2001:db8:abcd:1200::/56');
count = ecsCalls('ecs6.example').length;
await apiAnswer('ecs6.example', 'A', 'enhance=off&clientIp=2001:0db8:abcd:12aa:0:0:0:1');
assert.equal(ecsCalls('ecs6.example').length, count, 'equivalent IPv6 /56 must share cache');
await apiAnswer('bad-ecs.example', 'A', 'enhance=off&clientIp=2001::db8::1');
assert.equal(new URL(ecsCalls('bad-ecs.example')[0]).searchParams.has('edns_client_subnet'), false);
const ttl = await apiAnswer('ttl.example', 'A', 'enhance=off');
assert.equal(ttl.ttl, 12);
const ttlKey = [...cache.keys()].find(k => k.includes('/upstream-v2/') && k.includes('/ttl.example/'));
assert.ok(ttlKey);
const old = cache.get(ttlKey);
const headers = new Headers(old.headers);
headers.set('X-DNS-Stored-At', String(Date.now() - 5000));
cache.set(ttlKey, new Response(await old.clone().text(), { headers }));
const cached = await apiAnswer('ttl.example', 'A', 'enhance=off');
assert.ok(cached.ttl <= 7 && cached.ttl > 0, 'cache hit must age TTL');
const wireTtl = await wireAnswer('ttl.example', 1, 'enhance=off');
assert.ok(wireTtl.readUInt32BE(question('ttl.example').length + 6) <= 7, 'wire TTL must age too');
// JSON cached TTL must not round 900ms of elapsed time back to zero.
// An entry timestamp from the future must be discarded, not given a fresh TTL.
headers.set('X-DNS-Stored-At', String(Date.now() - 900));
cache.set(ttlKey, new Response(await old.clone().text(), { headers }));
count = ecsCalls('ttl.example').length;
const fractionalJson = await apiAnswer('ttl.example', 'A', 'enhance=off');
assert.equal(ecsCalls('ttl.example').length, count, 'subsecond JSON cache should still be reusable');
assert.ok(fractionalJson.ttl > 0 && fractionalJson.ttl <= 11,
  'subsecond JSON cache hit must conservatively age the TTL');
headers.set('X-DNS-Stored-At', String(Date.now() + 120000));
cache.set(ttlKey, new Response(await old.clone().text(), { headers }));
count = ecsCalls('ttl.example').length;
await apiAnswer('ttl.example', 'A', 'enhance=off');
assert.ok(ecsCalls('ttl.example').length > count, 'clock-rollback JSON cache must refetch');
headers.set('X-DNS-Stored-At', String(Date.now() - 20000));
cache.set(ttlKey, new Response(await old.clone().text(), { headers }));
count = ecsCalls('ttl.example').length;
await apiAnswer('ttl.example', 'A', 'enhance=off');
assert.ok(ecsCalls('ttl.example').length > count, 'expired cache must refetch');
await apiAnswer('zero.example', 'A', 'enhance=off');
count = ecsCalls('zero.example').length;
await apiAnswer('zero.example', 'A', 'enhance=off');
assert.ok(ecsCalls('zero.example').length > count, 'TTL zero must not cache');
for (const [name, rcode] of [['missing.example.cn',3], ['failure.example.cn',2]]) {
  assert.equal((await apiAnswer(name, 'A', 'enhance=off')).rcode, rcode);
  const result = await request('/ech', { method:'POST', headers:{'Content-Type':'application/dns-message'}, body:question(name) });
  assert.equal(Buffer.from(await result.arrayBuffer()).readUInt16BE(2) & 15, rcode);
}
const ech = await apiAnswer('cloudflare.com', 'HTTPS', 'enhance=off&ech=ech-race.example');
assert.equal(ech.ech, 'AAECAw==', 'ECH lookup must prefer a record that actually contains ECH');
// RFC3597 HTTPS RDATA must have the declared number of complete hex octets.
// Never manufacture an ECH key from truncated or non-hex bytes.
assert.equal((await apiAnswer('cloudflare.com','HTTPS',
  'enhance=off&ech=rfc3597-valid.example')).ech,'AQID');
for(const host of ['rfc3597-truncated.example','rfc3597-badhex.example',
  'rfc3597-badtarget.example','rfc3597-trailing.example','rfc3597-shortparam.example']) {
  const value=await apiAnswer('cloudflare.com','HTTPS','enhance=off&ech='+host);
  assert.ok(!value.ech,'invalid RFC3597 ECH must not be offered: '+host);
}
const json = await request('/api/query?domain=ecs.example&type=A&clientIp=192.0.2.1');
assert.equal(json.headers.get('Cache-Control'), 'no-store');
// ECH RR lifetime must not outlive its actual configuration; fake aliases follow it too.
assert.ok(ech.ttl >= 0 && ech.ttl <= 60);
for (const name of ['cloudflare.com', 'cf.ech']) {
  const body = question(name, 65);
  const path = '/ech?enhance=off&ech=ech-race.example';
  const post = await request(path, { method: 'POST', headers: { 'Content-Type': 'application/dns-message' }, body });
  const get = await request(path + '&dns=' + body.toString('base64url'));
  for (const response of [post, get]) {
    const packet = Buffer.from(await response.arrayBuffer());
    assert.equal(packet.readUInt16BE(2) & 15, 0);
    assert.equal(packet.readUInt16BE(6), 1);
    assert.ok(packet.readUInt32BE(body.length + 6) <= 60, name + ' ECH TTL');
    assert.equal(response.headers.get('X-Cache'), null, 'HTTPS RR must not use static address cache');
  }
}
const unavailable = await request('/ech?ech=no-ech.example', { method: 'POST', headers: {'Content-Type':'application/dns-message'}, body: question('cf.ech', 65) });
assert.equal(Buffer.from(await unavailable.arrayBuffer()).readUInt16BE(2) & 15, 2, 'missing ECH config must not masquerade as successful fake ECH');
const staticBody = question('cloudflare.com', 1);
const staticClock = Date.now;
const staticStart = staticClock();
try {
  Date.now = () => staticStart;
  const staticPost = await request('/ech', { method:'POST', headers:{'Content-Type':'application/dns-message'}, body:staticBody });
  const staticGet = await request('/ech?dns=' + staticBody.toString('base64url'));
  const staticOriginal = Buffer.from(await staticPost.arrayBuffer());
  assert.deepEqual(staticOriginal, Buffer.from(await staticGet.arrayBuffer()), 'GET and POST use the same static answer path');
  assert.equal(staticGet.headers.get('X-Cache'), 'DOH_HIT');
  const originalTTL = staticOriginal.readUInt32BE(staticBody.length + 6);
  assert.equal(staticPost.headers.get('Cache-Control'),'no-store');
  assert.equal(staticGet.headers.get('Cache-Control'),`private, max-age=${Math.min(originalTTL,300)}`);
  assert.ok(staticGet.headers.get('Vary').includes('X-Enhance'));
  const personalized = await request('/ech?dns='+staticBody.toString('base64url')+'&shuffle=false');
  assert.equal(personalized.headers.get('Cache-Control'),'no-store');
  const headerPersonalized = await request('/ech?dns='+staticBody.toString('base64url'),{headers:{'X-Shuffle':'false'}});
  assert.equal(headerPersonalized.headers.get('Cache-Control'),'no-store');
  const authorized = await request('/ech?dns='+staticBody.toString('base64url'),{headers:{Authorization:'Bearer test'}});
  assert.equal(authorized.headers.get('Cache-Control'),'no-store');
  const sharedStatic = cache.get('https://dns-cache/ech-v3/cloudflare.com:1');
  assert.ok(sharedStatic, 'positive response should be shared');
  assert.equal(sharedStatic.headers.get('X-DNS-Stored-At'), String(staticStart));
  assert.equal(sharedStatic.headers.get('Cache-Control'), `public, max-age=${Math.min(originalTTL, 300)}, s-maxage=${Math.min(originalTTL, 300)}`);
  Date.now = () => staticStart + 5000;
  const aged = await request('/ech?dns=' + staticBody.toString('base64url'));
  assert.equal(aged.headers.get('X-Cache'), 'DOH_HIT');
  assert.equal(Buffer.from(await aged.arrayBuffer()).readUInt32BE(staticBody.length + 6), originalTTL - 5);
  assert.equal(aged.headers.get('Cache-Control'),`private, max-age=${Math.min(originalTTL-5,300)}`);
  Date.now = () => staticStart + Math.min(originalTTL, 300)*1000;
  const expired = await request('/ech?dns=' + staticBody.toString('base64url'));
  assert.equal(expired.headers.get('X-Cache'), 'DOH_MISS', 'expired shared entries must not renew the local TTL');
} finally {
  Date.now = staticClock;
}
{
// Static JSON cache must retain the original age even when promoted from Cache API.
const jsonClock = Date.now;
const jsonStart = jsonClock();
const jsonDomain = 'ttl-regression.cloudflare.com';
const jsonPath = '/api/query?domain=' + jsonDomain + '&type=A';
const jsonKey = 'https://dns-cache/static/v3:' + jsonDomain + ':A';
try {
  Date.now = () => jsonStart;
  const first = await request(jsonPath);
  const firstBody = await first.json();
  assert.equal(firstBody.ttl, 300);
  assert.equal(first.headers.get('Cache-Control'), 'public, max-age=300, s-maxage=300');
  assert.ok(cache.get(jsonKey));
  Date.now = () => jsonStart + 5000;
  const aged = await request(jsonPath);
  assert.equal(aged.headers.get('X-Cache'), 'STATIC_HIT');
  assert.equal((await aged.json()).ttl, 295);
  assert.equal(aged.headers.get('Cache-Control'), 'public, max-age=295, s-maxage=295');
  Date.now = () => jsonStart + 300000;
  const expired = await request(jsonPath);
  assert.equal(expired.headers.get('X-Cache'), null, 'expired shared JSON must not renew local lifetime');
  const sharedDomain = 'shared-ttl.cloudflare.com';
  const sharedKey = 'https://dns-cache/static/v3:' + sharedDomain + ':A';
  cache.set(sharedKey, Response.json({domain:sharedDomain,type:'A',answers:['192.0.2.1'],ttl:30}, {
    headers:{'X-DNS-Stored-At':String(Date.now()-10000)}
  }));
  const shared = await request('/api/query?domain='+sharedDomain+'&type=A');
  assert.equal(shared.headers.get('X-Cache'), 'STATIC_HIT');
  assert.equal((await shared.json()).ttl, 20);
  Date.now = () => jsonStart + 320000;
  const expiredShared = await request('/api/query?domain='+sharedDomain+'&type=A');
  assert.equal(expiredShared.headers.get('X-Cache'), null);
  const invalidDomain = 'invalid-ttl.cloudflare.com';
  cache.set('https://dns-cache/static/v3:'+invalidDomain+':A', Response.json({
    domain:invalidDomain,type:'A',answers:[],rcode:2,ttl:300
  }, {headers:{'X-DNS-Stored-At':String(Date.now())}}));
  const invalid = await request('/api/query?domain='+invalidDomain+'&type=A');
  assert.equal(invalid.headers.get('X-Cache'), null, 'failed responses cannot enter the positive cache');
  assert.ok((await invalid.json()).answers.length);
} finally {
  Date.now = jsonClock;
}
}
const txt = await request('/api/query?domain=cloudflare.com&type=TXT');
assert.equal(txt.headers.get('Cache-Control'), 'no-store', 'dynamic TXT must not use fixed-address cache');
count = ecsCalls('ech-race.example').length;
await apiAnswer('cloudflare.com', 'HTTPS', 'enhance=off&ech=ech-race.example&clientIp=192.0.2.123');
assert.ok(ecsCalls('ech-race.example').length > count, 'custom ECH config is isolated by ECS prefix');
count = ecsCalls('ech-race.example').length;
await apiAnswer('cloudflare.com', 'HTTPS', 'enhance=off&ech=ECH-RACE.EXAMPLE.&clientIp=192.0.2.222');
assert.equal(ecsCalls('ech-race.example').length, count, 'same ECH name and prefix share cached config');
await apiAnswer('cloudflare.com', 'HTTPS', 'enhance=off&ech=ech-race.example&clientIp=192.0.3.1');
assert.ok(ecsCalls('ech-race.example').length > count, 'different ECS prefix must not reuse custom ECH');
// A fast valid answer should need just one upstream, and failure must still reach alternatives.
await apiAnswer('hedge-fast.example', 'A', 'enhance=off');
assert.equal(ecsCalls('hedge-fast.example').length, 1);
assert.ok((await apiAnswer('hedge-failure.example', 'A', 'enhance=off')).answers.length > 0);
assert.ok(ecsCalls('hedge-failure.example').some(c => new URL(c).hostname === 'cloudflare-dns.com'));
const nativeMeta = await apiAnswer('www.facebook.com', 'HTTPS', 'enhance=off');
assert.equal(nativeMeta.ech, 'AAECAw==');
assert.equal(nativeMeta.echSource, 'dns');
assert.ok(nativeMeta.ttl <= 42);
const legacyMeta = await apiAnswer('www.instagram.com', 'HTTPS', 'enhance=off');
assert.equal(legacyMeta.echSource, 'legacy-meta');
assert.ok(legacyMeta.ech && legacyMeta.ttl <= 60);
const fbWire = await wireAnswer('fb.ech', 65, 'enhance=off');
assert.ok(fbWire.readUInt32BE(question('fb.ech',65).length + 6) <= 42);
const cfOwner = await apiAnswer('owner.example','A','enhance=off&best=true&clientIp=192.0.2.1');
assert.ok(cfOwner.answers.includes('104.18.10.118'));
const mixedOwner = await apiAnswer('owner.example','A','enhance=off&best=true&clientIp=192.0.3.1');
assert.deepEqual(mixedOwner.answers, ['104.16.1.1','203.0.113.17']);
const ownerKey = [...cache.keys()].find(k => k.includes('owner-v2:owner.example:') && k.includes('192.0.2.'));
assert.ok(ownerKey, 'owner detection cache must include ECS prefix');
const ownerEntry = await cache.get(ownerKey).clone().json();
assert.ok(ownerEntry.expire - Date.now() <= 20000, 'owner TTL must follow actual DNS');
const nativeThirdParty = await apiAnswer('owner.example','HTTPS','enhance=off&clientIp=192.0.2.1');
assert.equal(nativeThirdParty.echSource, undefined, 'third-party CDN detection must not rewrite default HTTPS');
// AliDNS uses an object instead of an array; ECS fallback retains domestic routing and cache isolation.
assert.deepEqual((await apiAnswer('alidns-object.example.cn','A','enhance=off')).answers,['203.0.113.52']);
const recovered = await apiAnswer('ecs-rejected.example.cn','A','enhance=off&clientIp=192.0.2.15');
assert.deepEqual(recovered.answers,['203.0.113.52']);
const domesticCalls = ecsCalls('ecs-rejected.example.cn').map(c=>new URL(c));
assert.ok(domesticCalls.some(u=>u.searchParams.get('edns_client_subnet')==='192.0.2.0/24'));
assert.ok(domesticCalls.some(u=>!u.searchParams.has('edns_client_subnet')));
assert.ok(domesticCalls.every(u=>['dns.alidns.com','doh.pub'].includes(u.hostname)));
assert.equal((await apiAnswer('wrong-question.example.cn','A','enhance=off')).rcode,2);
// Native direct profile must not apply random IPv6, hosts overrides or forced CDN addresses.
for(const name of ['www.google.com','x.com','api.x.com','pbs.twimg.com','t.co']){
  const a=await apiAnswer(name,'A','enhance=direct&best=true&ip4=1.2.3.4&rules='+encodeURIComponent(name+':1.2.3.4-noA'));
  assert.equal(a.policy,'native-direct');
  assert.deepEqual(a.answers,['203.0.113.17']);
  const v6=await apiAnswer(name,'AAAA','enhance=direct&no6=true');
  assert.deepEqual(v6.answers,['2001:db8::17']);
  const start=calls.length;
  const q=question(name,65);
  const r=await request('/ech?enhance=direct',{method:'POST',headers:{'Content-Type':'application/dns-message'},body:q});
  assert.equal(r.status,200);
  assert.equal(Buffer.from(await r.arrayBuffer()).readUInt16BE(2)&15,0);
  assert.ok(calls.slice(start).some(c=>c==='https://cloudflare-dns.com/dns-query'),'native wire forwarding');
}
assert.equal((await apiAnswer('notgoogle.com','A','enhance=direct')).policy,undefined);
assert.equal((await apiAnswer('x.com.evil.example','A','enhance=direct')).policy,undefined);
assert.deepEqual((await apiAnswer('www.google.com','A','enhance=rule')).answers,[],'legacy Google rule remains opt-in');
assert.equal((await apiAnswer('cloudflare.com','HTTPS','enhance=direct')).policy,undefined);
// Explicit local pins are isolated to exact names and address family, never shared.
const pinParams = 'enhance=direct&pins='+encodeURIComponent('www.google.com=2001:db8::44,2001:db8::45;x.com=203.0.113.88');
const pinned=await apiAnswer('www.google.com','AAAA',pinParams);
assert.deepEqual(pinned.answers,['2001:db8::44','2001:db8::45']);
assert.equal(pinned.policy,'local-pins');
assert.equal(pinned.ttl,30);
assert.deepEqual((await apiAnswer('www.google.com','A',pinParams)).answers,['203.0.113.17']);
assert.deepEqual((await apiAnswer('accounts.google.com','AAAA',pinParams)).answers,['2001:db8::17']);
assert.deepEqual((await apiAnswer('www.google.com','AAAA','enhance=direct')).answers,['2001:db8::17']);
assert.deepEqual((await apiAnswer('x.com','A',pinParams)).answers,['203.0.113.88']);
assert.equal((await apiAnswer('x.com','HTTPS',pinParams)).policy,'native-direct');
const pinPacket=await wireAnswer('www.google.com',28,pinParams);
assert.equal(pinPacket.readUInt16BE(6),2);
assert.equal(pinPacket.readUInt32BE(question('www.google.com',28).length+6),30);
assert.equal(pinPacket.subarray(question('www.google.com',28).length+12,question('www.google.com',28).length+28).toString('hex'),'20010db8000000000000000000000044');
assert.equal((await apiAnswer('www.google.com','AAAA','enhance=direct&pins=www.google.com%3Dinvalid')).policy,'native-direct');
assert.equal((await apiAnswer('example.com','A','enhance=direct&pins=example.com%3D1.2.3.4')).policy,undefined);
// X HTTP/3 experiment: exact host, explicit IP, aligned wire and JSON records.
const xh3='enhance=direct&xh3=172.66.0.227';
const xa=await apiAnswer('x.com','A',xh3);
assert.deepEqual(xa.answers,['172.66.0.227']);
const xhttps=await apiAnswer('x.com','HTTPS',xh3);
assert.equal(xhttps.policy,'x-http3');
assert.equal(xhttps.alpn,'h3,h2');
assert.deepEqual(xhttps.ipv4hints,['172.66.0.227']);
assert.equal(xhttps.ech,null);
assert.equal(xhttps.ttl,30);
const xwire=await wireAnswer('x.com',65,xh3);
assert.equal(xwire.readUInt16BE(6),1);
assert.equal(xwire.readUInt32BE(question('x.com',65).length+6),30);
// Priority 1, root target, alpn=h3,h2, ipv4hint 172.66.0.227, no ECH or no-default-alpn.
assert.equal(xwire.subarray(question('x.com',65).length+12,question('x.com',65).length+33).toString('hex'),'0001000001000602683302683200040004ac4200e3');
assert.deepEqual((await apiAnswer('x.com','A',xh3+'&pins=x.com%3D203.0.113.88')).answers,['172.66.0.227']);
assert.equal((await apiAnswer('api.x.com','HTTPS',xh3)).policy,'native-direct');
assert.equal((await apiAnswer('www.google.com','HTTPS',xh3)).policy,'native-direct');
assert.equal((await apiAnswer('x.com','HTTPS','enhance=direct')).policy,'native-direct');
assert.equal((await apiAnswer('x.com','HTTPS','enhance=direct&xh3=bad')).policy,'native-direct');
assert.equal((await apiAnswer('x.com','HTTPS','enhance=off&xh3=172.66.0.227')).policy,undefined);
// Only Internet-class questions may enter the Balanced positive cache.
// Other DNS classes must retain their original wire semantics and never reuse a positive IN cache.
const nonInternetQuery = question('non-in-class.example',1,{qclass:3});
for(let i=0;i<2;i++) {
  const nonInternetReply=await request('/ech?enhance=balanced',{
    method:'POST',headers:{'Content-Type':'application/dns-message'},body:nonInternetQuery
  });
  assert.equal(nonInternetReply.headers.get('X-Cache'),null,'non-IN question must bypass positive cache');
}
// Balanced daily mode preserves complete native responses and routing.
const daily='enhance=balanced';
const wireCalls = () => calls.filter(u=>u.endsWith('/dns-query'));
for (const [name, group] of [['www.taobao.com','domestic'],['www.example.cn','domestic'],['x.com','international'],['www.google.com','international'],['cloudflare.com','international']]) {
  for (const type of [1,28,65,16]) {
    const start=wireCalls().length;
    await wireAnswer(name,type,daily+'&best=true&ip4=1.2.3.4&xh3=172.66.0.227');
    const hosts=wireCalls().slice(start).map(u=>new URL(u).hostname);
    assert.ok(hosts.length>0);
    assert.ok(hosts.every(h=>(group==='domestic'?['dns.alidns.com','doh.pub']:['cloudflare-dns.com','dns.google']).includes(h)), name+' '+type+' '+hosts);
  }
  const value=await apiAnswer(name,'A',daily+'&best=true&ip4=1.2.3.4');
  assert.equal(value.policy,'balanced-'+group);
  assert.deepEqual(value.answers,['203.0.113.17']);
}
const beforeDaily=wireCalls().length;
const dailyEdns=question('www.example.cn',65,{ednsDo:true});
const dailyReply=Buffer.from(await (await request('/ech?'+daily,{method:'POST',headers:{'Content-Type':'application/dns-message'},body:dailyEdns})).arrayBuffer());
assert.equal(dailyReply.readUInt16BE(10),1);
assert.deepEqual(dailyReply.subarray(12),dailyEdns.subarray(12));
assert.ok(wireCalls().slice(beforeDaily).every(u=>['dns.alidns.com','doh.pub'].includes(new URL(u).hostname)));
const beforeFallback=wireCalls().length;
domesticWireOutage=true;
await wireAnswer('www.example.cn',1,daily);
domesticWireOutage=false;
const fallbackHosts=wireCalls().slice(beforeFallback).map(u=>new URL(u).hostname);
assert.ok(fallbackHosts.some(h=>['dns.alidns.com','doh.pub'].includes(h)));
assert.ok(fallbackHosts.some(h=>['cloudflare-dns.com','dns.google'].includes(h)));
assert.equal((await apiAnswer('failure.example.cn','A',daily)).policy,'balanced-fallback');
assert.equal((await apiAnswer('missing.example.cn','A',daily)).rcode,3);
assert.equal((await apiAnswer('missing.example.cn','A',daily)).policy,'balanced-domestic');
const getQuery=question('www.example.cn',1);
const getDaily=await request('/ech?'+daily+'&dns='+getQuery.toString('base64url'));
assert.equal(Buffer.from(await getDaily.arrayBuffer()).readUInt16BE(0),0x1234);
// Domestic ECS is explicit or automatic for mainland clients, and only scoped to domestic A/AAAA/HTTPS.
for(const name of ['www.bilibili.com','p3.douyinpic.com','res.wx.qq.com','img.alicdn.com','api.xiaohongshu.com']){
  assert.equal((await apiAnswer(name,'A',daily)).policy,'balanced-domestic');
}
assert.equal((await apiAnswer('qq.com.evil.example','A',daily)).policy,'balanced-international');
for(const name of ['api.biliapi.net','api.biliapi.com','upos.bilivideo.net','lf.douyinstatic.com','api.snssdk.com','www.tencent.com','res.weixin.com','img.taobaocdn.com','img.jdcdn.com','img.126.net','www.tudou.com']){
  assert.equal((await apiAnswer(name,'A',daily)).policy,'balanced-domestic',name);
  const start=wireBodies.length;
  await wireAnswer(name,1,daily);
  assert.ok(wireBodies.slice(start).length>0);
  assert.ok(wireBodies.slice(start).every(x=>['dns.alidns.com','doh.pub'].includes(x.host)),name);
}
for(const name of ['biliapi.net.example.com','notjdcdn.com','tencent.com.example.com','www.tiktok.com','www.youtube.com']){
  assert.equal((await apiAnswer(name,'A',daily)).policy,'balanced-international',name);
}
const ecsDaily=daily+'&cnEcs=on&clientIp=192.0.2.123';
const original=question('www.taobao.com',1);
let startEcs=wireBodies.length;
const resultEcs=await wireAnswer('www.taobao.com',1,ecsDaily);
let sent=wireBodies.slice(startEcs);
assert.ok(sent.some(x=>x.body.subarray(-11).toString('hex')==='0008000700011800c00002'));
assert.equal(resultEcs.readUInt16BE(10),0,'injected OPT must not leak to stub');
assert.deepEqual(resultEcs.subarray(12),original.subarray(12));
startEcs=wireBodies.length;
await wireAnswer('www.taobao.com',28,daily+'&cnEcs=on&clientIp=2001%3Adb8%3A1234%3A5678%3A%3A1');
assert.ok(wireBodies.slice(startEcs).some(x=>x.body.subarray(-15).toString('hex')==='0008000b0002380020010db8123456'));
for(const [name,type,params] of [['www.google.com',1,ecsDaily],['www.taobao.com',16,ecsDaily],['www.taobao.com',1,daily+'&cnEcs=off&clientIp=192.0.2.123']]){
  const start=wireBodies.length; await wireAnswer(name,type,params);
  assert.ok(wireBodies.slice(start).every(x=>x.body.readUInt16BE(10)===0));
}
const emptyOpt=Buffer.concat([original,Buffer.from([0,0,41,4,208,0,0,0,0,0,0])]);
emptyOpt.writeUInt16BE(1,10);
startEcs=wireBodies.length;
const optResponse=Buffer.from(await (await request('/ech?'+ecsDaily,{method:'POST',headers:{'Content-Type':'application/dns-message'},body:emptyOpt})).arrayBuffer());
assert.ok(wireBodies.slice(startEcs).some(x=>x.body.subarray(-11).toString('hex')==='0008000700011800c00002'));
assert.deepEqual(optResponse.subarray(12),emptyOpt.subarray(12),'client empty OPT retained, injected ECS removed');
const existing=Buffer.concat([emptyOpt,Buffer.from([0,8,0,7,0,1,24,0,198,51,100])]);
existing.writeUInt16BE(11,emptyOpt.length-2);
startEcs=wireBodies.length;
await request('/ech?'+ecsDaily,{method:'POST',headers:{'Content-Type':'application/dns-message'},body:existing});
assert.ok(wireBodies.slice(startEcs).every(x=>x.body.equals(existing)),'existing client ECS untouched');
for(const mode of ['reject','mismatch']){
  ecsReject=mode==='reject';ecsMismatch=mode==='mismatch';startEcs=wireBodies.length;
  const packet=await wireAnswer('www.taobao.com',1,ecsDaily);
  ecsReject=false;ecsMismatch=false;
  assert.equal(packet.readUInt16BE(10),0);
  assert.ok(wireBodies.slice(startEcs).some(x=>x.body.equals(original)),'retry original domestic query after ECS failure');
  assert.ok(wireBodies.slice(startEcs).every(x=>['dns.alidns.com','doh.pub'].includes(x.host)));
}
const autoReq=new Request('https://resolver.example/ech?'+daily,{method:'POST',headers:{'Content-Type':'application/dns-message','CF-Connecting-IP':'192.0.2.123'},body:original});
Object.defineProperty(autoReq,'cf',{value:{country:'CN'}});
startEcs=wireBodies.length;
await worker.fetch(autoReq,env,ctx);
assert.ok(wireBodies.slice(startEcs).some(x=>x.body.subarray(-11).toString('hex')==='0008000700011800c00002'));

// cnEcs=auto must follow Cloudflare's country metadata: mainland clients receive
// a normalized ECS prefix, while overseas clients using the same URL do not.
// Explicit cnEcs=on remains an intentional override for overseas clients.
async function countryWire(name,country,ip,params=daily) {
  const req=new Request('https://resolver.example/ech?'+params,{
    method:'POST',
    headers:{'Content-Type':'application/dns-message','CF-Connecting-IP':ip},
    body:question(name,1)
  });
  Object.defineProperty(req,'cf',{value:{country}});
  const start=wireBodies.length;
  const response=await worker.fetch(req,env,ctx);
  assert.equal(response.status,200);
  const packet=Buffer.from(await response.arrayBuffer());
  const sent=wireBodies.slice(start);
  assert.ok(sent.length>0,'country-scoped request must reach an upstream');
  return {packet,sent};
}
const autoOverseas=await countryWire('auto-overseas.example.cn','US','198.51.100.123');
assert.ok(autoOverseas.sent.every(x=>x.body.readUInt16BE(10)===0),
  'cnEcs=auto must not inject ECS for a non-mainland client');
assert.ok(autoOverseas.sent.every(x=>['dns.alidns.com','doh.pub'].includes(x.host)),
  'country metadata must not change domestic-domain upstream routing');
const explicitOverseas=await countryWire('explicit-overseas.example.cn','US','198.51.100.123',daily+'&cnEcs=on');
assert.ok(explicitOverseas.sent.some(x=>x.body.subarray(-11).toString('hex')==='0008000700011800c63364'),
  'cnEcs=on must remain an explicit overseas override');
const autoInternational=await countryWire('www.google.com','CN','192.0.2.123');
assert.ok(autoInternational.sent.every(x=>x.body.readUInt16BE(10)===0),
  'cnEcs=auto must never inject ECS into international upstream queries');
assert.ok(autoInternational.sent.every(x=>['cloudflare-dns.com','dns.google'].includes(x.host)),
  'mainland client country must not reroute international domains');
const jsonStart=calls.length;
await apiAnswer('www.taobao.com','A',ecsDaily);
assert.ok(calls.slice(jsonStart).some(u=>new URL(u).searchParams.get('edns_client_subnet')==='192.0.2.0/24'));
// HTTPS console preserves alias-mode and all service records, and reports real errors.
const panel=await apiAnswer('https-panel.example','HTTPS','enhance=off');
assert.deepEqual(panel.httpsRecords.map(r=>r.data),['0 svc.example.','1 . alpn=h2,h3']);
assert.equal(panel.ttl,40);
assert.equal((await apiAnswer('https-failure.example','HTTPS','enhance=off')).rcode,2);
assert.equal((await apiAnswer('cloudflare.com','AAAA','enhance=off')).blocked,true);
assert.ok((await apiAnswer('cloudflare.com','HTTPS','enhance=off')).httpsRecords.length);
// Positive domestic cache: TTL aging, transaction IDs, exact question casing, ECS isolation.
const cacheDomain='cache-test.example.cn';
const cacheQuestion=question(cacheDomain,1);
binaryReplyOverride=query=>{
  const end=cacheQuestion.length;
  const reply=Buffer.from(query);
  reply.writeUInt16BE(0x8180,2);reply.writeUInt16BE(1,6);
  const rr=Buffer.from([0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,203,0,113,19]);
  return Buffer.concat([reply.subarray(0,end),rr,reply.subarray(end)]);
};
async function cacheReq(params= daily, q=cacheQuestion){
  const r=await request('/ech?'+params,{method:'POST',headers:{'Content-Type':'application/dns-message'},body:q});
  return {hit:r.headers.get('X-Cache'),packet:Buffer.from(await r.arrayBuffer())};
}
let cacheStart=wireBodies.length;
const firstCache=await cacheReq();
assert.equal(firstCache.hit,null);
assert.ok(wireBodies.length>cacheStart);
cacheStart=wireBodies.length;
const changedId=Buffer.from(cacheQuestion);changedId.writeUInt16BE(0x9876,0);
const realNow=Date.now;
Date.now=()=>realNow()+5000;
const hitCache=await cacheReq(daily,changedId);
Date.now=realNow;
assert.equal(hitCache.hit,'DOMESTIC_HIT');
assert.equal(wireBodies.length,cacheStart);
assert.equal(hitCache.packet.readUInt16BE(0),0x9876);
// The mocked 5s advance plus real elapsed milliseconds conservatively ages TTL by 5–6s.
assert.ok([54,55].includes(hitCache.packet.readUInt32BE(cacheQuestion.length+6)));
// Clock rollback invalidates domestic cache instead of restoring a full TTL.
Date.now=()=>realNow()-120000;
const rollbackDomestic=await cacheReq(daily,changedId);
Date.now=realNow;
assert.equal(rollbackDomestic.hit,null);
assert.equal(rollbackDomestic.packet.readUInt16BE(0),0x9876);
assert.equal((await cacheReq(daily+'&cnEcs=on&clientIp=192.0.2.123')).hit,null);
assert.equal((await cacheReq(daily+'&cnEcs=on&clientIp=192.0.2.222')).hit,'DOMESTIC_HIT');
assert.equal((await cacheReq(daily+'&cnEcs=on&clientIp=198.51.100.123')).hit,null);
const upper=question('Cache-test.example.cn',1);
assert.equal((await cacheReq(daily,upper)).hit,null);
Date.now=()=>realNow()+61000;
assert.equal((await cacheReq()).hit,null);
Date.now=realNow;
const domesticCacheReplyOverride=binaryReplyOverride;
binaryReplyOverride=null;
// Administrator-only metrics reflect actual final responses and cache events.
const auth={headers:{Authorization:'Bearer testsecret'}};
const admin={DOH_ADMIN_TOKEN:'testsecret'};
async function monitor(){const r=await request('/log',auth,admin);assert.equal(r.status,200);assert.equal(r.headers.get('Cache-Control'),'no-store');return (await r.json()).metrics;}
assert.equal((await request('/log',{},admin)).status,404);
assert.equal((await request('/log',auth,{})).status,404);
const shell=await request('/monitor');assert.equal(shell.status,200);assert.equal(shell.headers.get('Cache-Control'),'no-store');
// The preceding expiry and rollback tests evicted the entry; warm it before
// asserting a subsequent cache hit in the metrics test. Restore the
// deterministic positive upstream response before warming the cache.
binaryReplyOverride=domesticCacheReplyOverride;
await cacheReq();
const beforeMetrics=await monitor();
await cacheReq();
binaryReplyOverride=null;
simulateBinaryOutage=true;
await request('/doh',{method:'POST',headers:{'Content-Type':'application/dns-message'},body:question('outage.example')});
simulateBinaryOutage=false;
await request('/doh?dns=AA');
const afterMetrics=await monitor();
assert.equal(afterMetrics.scope,'isolate');
assert.equal(afterMetrics.wire.requests-beforeMetrics.wire.requests,3);
assert.equal(afterMetrics.wire.completed-beforeMetrics.wire.completed,3);
assert.equal(afterMetrics.wire.rcode['2']-beforeMetrics.wire.rcode['2'],1);
assert.equal(afterMetrics.wire.httpErrors-beforeMetrics.wire.httpErrors,1);
assert.equal(afterMetrics.cache.domestic.hits-beforeMetrics.cache.domestic.hits,1);
assert.equal(afterMetrics.routing.domestic-beforeMetrics.routing.domestic,1);
assert.ok(afterMetrics.cache.json.hits>0);
assert.ok(afterMetrics.ecs.wireAttempts>0&&afterMetrics.ecs.wireRetries>0);
assert.ok(afterMetrics.upstreams.some(u=>u.failed>0));
assert.ok(!JSON.stringify(afterMetrics).includes(cacheDomain));
// Optional global analytics records final DNS outcomes, never names or addresses.
const points=[];
const analyticsEnv={...admin,DOH_ANALYTICS:{writeDataPoint(p){points.push(p);}}};
await request('/doh',{method:'POST',headers:{'Content-Type':'application/dns-message'},body:question('analytics.example')},analyticsEnv);
await request('/doh?dns=AA',{},analyticsEnv);
assert.equal(points.length,2);
assert.deepEqual(points[0].indexes,['doh']);
assert.deepEqual(points[0].blobs,['0','none','other','POST','doh']);
assert.deepEqual(points[1].blobs,['http_error','none','other','GET','doh']);
assert.ok(points.every(p=>p.doubles.length===1&&p.doubles[0]>=0));
assert.ok(!JSON.stringify(points).includes('analytics.example'));
// The optional global write records routes, including safe international fallback.
const metricOpts={method:'POST',headers:{'Content-Type':'application/dns-message'}};
const domesticMetric=await request('/ech?enhance=balanced',
  {...metricOpts,body:question('analytics-domestic.example.cn')},analyticsEnv);
assert.equal(domesticMetric.headers.get('X-DNS-Route'),'domestic');
const internationalMetric=await request('/ech?enhance=balanced',
  {...metricOpts,body:question('analytics-international.example.com')},analyticsEnv);
assert.equal(internationalMetric.headers.get('X-DNS-Route'),'international');
domesticWireOutage=true;
const fallbackMetric=await request('/ech?enhance=balanced',
  {...metricOpts,body:question('analytics-fallback.example.cn')},analyticsEnv);
domesticWireOutage=false;
assert.equal(fallbackMetric.headers.get('X-DNS-Route'),'domestic_fallback');
assert.equal(points.length,5);
assert.deepEqual(points.slice(2).map(p=>p.blobs[2]),['domestic','international','domestic_fallback']);
assert.ok(points.every(p=>p.blobs.length===5));
assert.ok(!JSON.stringify(points).includes('analytics-domestic.example.cn'));
const staticMetricBody=question('analytics-static.cloudflare.com',1);
await request('/ech',{...metricOpts,body:staticMetricBody},analyticsEnv);
const staticMetric=await request('/ech',{...metricOpts,body:staticMetricBody},analyticsEnv);
assert.equal(staticMetric.headers.get('X-Cache'),'DOH_HIT');
assert.deepEqual(points.at(-1).blobs,['0','DOH_HIT','other','POST','ech']);
const failedAnalytics={...admin,DOH_ANALYTICS:{writeDataPoint(){throw new Error('analytics unavailable');}}};
assert.equal((await request('/doh',{method:'POST',headers:{'Content-Type':'application/dns-message'},body:question('analytics.example')},failedAnalytics)).status,200);
// Empty EDNS0 queries get a distinct cache entry; OPT flags are never aged.
const ednsDomain='edns-cache.example.cn', ednsBase=question(ednsDomain,1);
const ednsPlain=Buffer.concat([ednsBase,Buffer.from([0,0,41,4,208,0,0,0,0,0,0])]);
ednsPlain.writeUInt16BE(1,10);
function addressReply(query, questionEnd, code=0, positive=true){
  const reply=Buffer.from(query);reply.writeUInt16BE(0x8180|code,2);
  reply.writeUInt16BE(positive?1:0,6);
  const rr=Buffer.from([0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,203,0,113,29]);
  return positive?Buffer.concat([reply.subarray(0,questionEnd),rr,reply.subarray(questionEnd)]):reply;
}
binaryReplyOverride=q=>addressReply(q,ednsBase.length);
const ednsFirst=await cacheReq(daily,ednsPlain);
assert.equal(ednsFirst.hit,null);
assert.equal(ednsFirst.packet.readUInt16BE(10),1);
const ednsId=Buffer.from(ednsPlain);ednsId.writeUInt16BE(0x5678,0);
Date.now=()=>realNow()+5000;
const ednsHit=await cacheReq(daily,ednsId);
Date.now=realNow;
assert.equal(ednsHit.hit,'DOMESTIC_HIT');
assert.equal(ednsHit.packet.readUInt16BE(0),0x5678);
assert.ok([54,55].includes(ednsHit.packet.readUInt32BE(ednsBase.length+6)), 'EDNS cached TTL accounts for fractional elapsed time');
assert.deepEqual(ednsHit.packet.subarray(-11),ednsPlain.subarray(-11));
assert.equal((await cacheReq(daily,ednsBase)).hit,null,'plain query separate from EDNS');
const otherPayload=Buffer.from(ednsPlain);otherPayload.writeUInt16BE(4096,ednsBase.length+3);
assert.equal((await cacheReq(daily,otherPayload)).hit,null,'EDNS UDP size isolated');
const doOpt=Buffer.from(ednsPlain);doOpt.writeUInt16BE(0x8000,ednsBase.length+7);
assert.equal((await cacheReq(daily,doOpt)).hit,null);
assert.equal((await cacheReq(daily,doOpt)).hit,null,'DNSSEC DO bypasses cache');
const cookie=Buffer.concat([ednsPlain,Buffer.from([0,10,0,8,1,2,3,4,5,6,7,8])]);
cookie.writeUInt16BE(12,ednsPlain.length-2);
assert.equal((await cacheReq(daily,cookie)).hit,null);
assert.equal((await cacheReq(daily,cookie)).hit,null,'client EDNS cookie bypasses cache');
const ecsEdns=daily+'&cnEcs=on&clientIp=192.0.2.123';
assert.equal((await cacheReq(ecsEdns,ednsPlain)).hit,null);
assert.equal((await cacheReq(ecsEdns,ednsPlain)).hit,'DOMESTIC_HIT');
assert.equal((await cacheReq(daily+'&cnEcs=on&clientIp=198.51.100.123',ednsPlain)).hit,null);
// A response with its own nonempty EDNS options must not be cached.
const respOptionsDomain=question('response-opt.example.cn',1);
const respOptions=Buffer.concat([respOptionsDomain,ednsPlain.subarray(-11)]);respOptions.writeUInt16BE(1,10);
binaryReplyOverride=q=>{const r=addressReply(q,respOptionsDomain.length);const out=Buffer.concat([r,Buffer.from([0,15,0,2,0,0])]);out.writeUInt16BE(6,r.length-2);return out;};
assert.equal((await cacheReq(daily,respOptions)).hit,null);
assert.equal((await cacheReq(daily,respOptions)).hit,null);
// Domestic address selection waits for a second resolver when the first returns empty/NXDOMAIN.
const qualityDomain=question('quality.example.cn',1);let attempts=0;
binaryReplyOverride=q=>addressReply(q,qualityDomain.length,attempts++===0?3:0,attempts>1);
let quality=await cacheReq(daily,qualityDomain);
assert.equal(quality.packet.readUInt16BE(6),1);
assert.equal(quality.packet.readUInt16BE(2)&15,0);
assert.equal(attempts,2);
const nodataDomain=question('quality-nodata.example.cn',1);attempts=0;
binaryReplyOverride=q=>addressReply(q,nodataDomain.length,attempts++===0?3:0,false);
quality=await cacheReq(daily,nodataDomain);
assert.equal(quality.packet.readUInt16BE(2)&15,0);
assert.equal(quality.packet.readUInt16BE(6),0);
assert.equal(attempts,2);
const missingDomain=question('quality-missing.example.cn',1);attempts=0;
binaryReplyOverride=q=>{attempts++;return addressReply(q,missingDomain.length,3,false);};
quality=await cacheReq(daily,missingDomain);
assert.equal(quality.packet.readUInt16BE(2)&15,3);
assert.equal(attempts,2,'valid NXDOMAIN does not trigger international fallback');
// Truncation and EDNS extended errors are failed attempts, not usable address answers.
const truncatedDomain=question('quality-truncated.example.cn',1);attempts=0;
binaryReplyOverride=q=>{
  const p=addressReply(q,truncatedDomain.length);
  if(attempts++===0)p.writeUInt16BE(0x8380,2);
  return p;
};
quality=await cacheReq(daily,truncatedDomain);
assert.equal(quality.packet.readUInt16BE(2)&0x0200,0);
assert.equal(quality.packet.readUInt16BE(6),1);
assert.equal(attempts,2);
const badversBase=question('quality-badvers.example.cn',1);
const badversQuery=Buffer.concat([badversBase,ednsPlain.subarray(-11)]);
badversQuery.writeUInt16BE(1,10);attempts=0;
binaryReplyOverride=q=>{
  const p=addressReply(q,badversBase.length);
  if(attempts++===0)p.writeUInt32BE(0x01000000,p.length-6);
  return p;
};
quality=await cacheReq(daily,badversQuery);
assert.equal(quality.packet.readUInt32BE(quality.packet.length-6),0);
assert.equal(attempts,2);
// A nonzero EDNS version or duplicate OPT must not win the upstream race.
// Test with both the ECS-injected domestic request and the native international
// request; the second resolver gives a normal EDNS0 answer.
for (const malformed of ['version','duplicate']) {
  for (const [suffix,params] of [
    ['example.cn',daily+'&cnEcs=on&clientIp=192.0.2.123'],
    ['example.com',daily]
  ]) {
    const ednsBase=question('quality-'+malformed+'-opt.'+suffix,1);
    const ednsQuery=Buffer.concat([ednsBase,ednsPlain.subarray(-11)]);
    ednsQuery.writeUInt16BE(1,10);
    let ednsAttempts=0;
    binaryReplyOverride=q=>{
      let packet=addressReply(q,ednsBase.length);
      if(ednsAttempts++===0) {
        if(malformed==='version') {
          // A/IN answer is 16 bytes; OPT TTL begins five bytes into OPT.
          packet.writeUInt32BE(0x00010000,ednsBase.length+16+5);
        } else {
          packet=Buffer.concat([packet,ednsPlain.subarray(-11)]);
          packet.writeUInt16BE(2,10);
        }
      }
      return packet;
    };
    const result=await cacheReq(params,ednsQuery);
    assert.equal(ednsAttempts,2,'retry '+malformed+' OPT on '+suffix);
    assert.equal(result.packet.readUInt16BE(0),ednsQuery.readUInt16BE(0));
    assert.equal(result.packet.readUInt16BE(6),1);
    assert.equal(result.packet.readUInt16BE(10),1);
    assert.equal(result.packet.readUInt32BE(ednsBase.length+16+5),0,
      'only the healthy EDNS0 version may reach the client');
    assert.deepEqual(result.packet.subarray(12,ednsBase.length),ednsBase.subarray(12));
  }
}
binaryReplyOverride=null;
const fallbackDomain=question('quality-truncated-fallback.example.cn',1);attempts=0;
const routingBefore=(await monitor()).routing.fallback;
binaryReplyOverride=q=>{
  const p=addressReply(q,fallbackDomain.length);
  if(attempts++<2)p.writeUInt16BE(0x8380,2);
  return p;
};
quality=await cacheReq(daily,fallbackDomain);
assert.equal(quality.packet.readUInt16BE(2)&0x0200,0);
assert.equal(quality.packet.readUInt16BE(6),1);
assert.equal(attempts,3);
assert.equal((await monitor()).routing.fallback-routingBefore,1);
const allTruncated=question('quality-all-truncated.example.cn',1);attempts=0;
binaryReplyOverride=q=>{
  attempts++;const p=addressReply(q,allTruncated.length);
  p.writeUInt16BE(0x8380,2);return p;
};
quality=await cacheReq(daily,allTruncated);
assert.equal(quality.packet.readUInt16BE(2)&15,2);
assert.equal(attempts,4);
// Non-cacheable DNS types must also reject TC=1 and retry the other resolver.
const txtQuery=question('quality-truncated-txt.example.com',16);
attempts=0;
binaryReplyOverride=q=>{
  const p=Buffer.from(q);
  p.writeUInt16BE(attempts++===0?0x8380:0x8180,2);
  return p;
};
const txtResult=await cacheReq(daily,txtQuery);
assert.equal(attempts,2);
assert.equal(txtResult.packet.readUInt16BE(2)&0x0200,0);
assert.equal(txtResult.packet.readUInt16BE(2)&15,0);
assert.equal(txtResult.hit,null);
const allTxtTruncated=question('quality-all-truncated-txt.example.com',16);
attempts=0;
binaryReplyOverride=q=>{
  attempts++;
  const p=Buffer.from(q);p.writeUInt16BE(0x8380,2);return p;
};
const txtFailure=await cacheReq(daily,allTxtTruncated);
assert.equal(attempts,2);
assert.equal(txtFailure.packet.readUInt16BE(2)&15,2);
assert.equal(txtFailure.packet.readUInt16BE(2)&0x0200,0);
// When both resolvers fail, a synthetic SERVFAIL must retain the DNSSEC CD bit
// as well as RD, without copying upstream AD/TC or changing the transaction ID.
const cdFailureQuery=question('quality-cd-servfail.example.com',16);
cdFailureQuery.writeUInt16BE(cdFailureQuery.readUInt16BE(2)|0x0010,2);
attempts=0;
binaryReplyOverride=q=>{
  attempts++;
  const p=Buffer.from(q);p.writeUInt16BE(0x8380,2);return p;
};
const cdFailure=await cacheReq(daily,cdFailureQuery);
assert.equal(attempts,2);
assert.equal(cdFailure.packet.readUInt16BE(0),cdFailureQuery.readUInt16BE(0));
assert.equal(cdFailure.packet.readUInt16BE(2)&0x011f,0x0112,
  'synthetic SERVFAIL retains RD and CD while reporting RCODE=2');
assert.equal(cdFailure.packet.readUInt16BE(2)&0x0220,0,
  'synthetic SERVFAIL must not claim TC or AD');
// International balanced A/AAAA uses a separate native positive cache without ECS injection.
const intlBase=question('cache-international.example.com',1);
const intlQuery=Buffer.concat([intlBase,ednsPlain.subarray(-11)]);intlQuery.writeUInt16BE(1,10);
const intlMetricsBefore=(await monitor()).cache.international;
binaryReplyOverride=q=>addressReply(q,intlBase.length);
let intlStart=wireBodies.length;
const intlFirst=await cacheReq(daily+'&cnEcs=on&clientIp=192.0.2.123',intlQuery);
assert.equal(intlFirst.hit,null);
assert.ok(wireBodies.length>intlStart);
assert.ok(wireBodies.slice(intlStart).every(x=>['cloudflare-dns.com','dns.google'].includes(x.host)&&x.body.equals(intlQuery)));
intlStart=wireBodies.length;
const intlId=Buffer.from(intlQuery);intlId.writeUInt16BE(0x4567,0);
// Subsecond cache hits must not return the full original TTL to downstream caches.
Date.now=()=>realNow()+900;
const intlSubsecond=await cacheReq(daily,intlId);
Date.now=realNow;
assert.equal(intlSubsecond.hit,'INTERNATIONAL_HIT');
assert.equal(intlSubsecond.packet.readUInt32BE(intlBase.length+6),59);
assert.equal(wireBodies.length,intlStart);
Date.now=()=>realNow()+5000;
const intlHit=await cacheReq(daily+'&cnEcs=on&clientIp=198.51.100.123',intlId);
Date.now=realNow;
assert.equal(intlHit.hit,'INTERNATIONAL_HIT');
assert.equal(wireBodies.length,intlStart);
assert.equal(intlHit.packet.readUInt16BE(0),0x4567);
assert.ok([54,55].includes(intlHit.packet.readUInt32BE(intlBase.length+6)),
  'cache TTL must age conservatively across the 5-second offset and subsecond execution time');
assert.deepEqual(intlHit.packet.subarray(-11),intlQuery.subarray(-11));
// A clock rollback must invalidate the entry, not restore its original TTL.
// The next request re-resolves and a subsequent normal-clock request can hit.
Date.now=()=>realNow()-120000;
const rollbackInternational=await cacheReq(daily+'&cnEcs=on&clientIp=198.51.100.123',intlId);
Date.now=realNow;
assert.equal(rollbackInternational.hit,null);
assert.equal(rollbackInternational.packet.readUInt16BE(0),0x4567);
assert.equal((await cacheReq(daily,intlId)).hit,null);
assert.equal((await cacheReq(daily,intlBase)).hit,null);
const intlDo=Buffer.from(intlQuery);intlDo.writeUInt16BE(0x8000,intlQuery.length-4);
assert.equal((await cacheReq(daily,intlDo)).hit,null);
assert.equal((await cacheReq(daily,intlDo)).hit,null);
const intlMetricsAfter=(await monitor()).cache.international;
assert.equal(intlMetricsAfter.hits-intlMetricsBefore.hits,2);
assert.equal(intlMetricsAfter.misses-intlMetricsBefore.misses,4);
assert.equal(intlMetricsAfter.bypasses-intlMetricsBefore.bypasses,2);
const intlNegative=question('cache-negative.example.com',1);
binaryReplyOverride=q=>addressReply(q,intlNegative.length,3,false);
assert.equal((await cacheReq(daily,intlNegative)).hit,null);
assert.equal((await cacheReq(daily,intlNegative)).hit,null);
// RFC 2181: a high-bit TTL must not enter the positive cache.
const invalidTtlQuery=question('cache-invalid-ttl.example.com',1);
binaryReplyOverride=q=>{
  const reply=Buffer.from(addressReply(q,invalidTtlQuery.length));
  reply.writeUInt32BE(0x80000000,invalidTtlQuery.length+6);
  return reply;
};
assert.equal((await cacheReq(daily,invalidTtlQuery)).hit,null);
assert.equal((await cacheReq(daily,invalidTtlQuery)).hit,null);
// Concurrent equivalent misses reuse only a validated positive cache entry.
const coalesceBase=question('coalesce.example.com',1);
const coalesceOther=Buffer.from(coalesceBase);coalesceOther.writeUInt16BE(0x9876,0);
binaryReplyOverride=q=>addressReply(q,coalesceBase.length);
const coalesceStart=wireBodies.length;
const coalesced=await Promise.all([cacheReq(daily,coalesceBase),cacheReq(daily,coalesceOther)]);
assert.equal(coalesced[0].packet.readUInt16BE(0),0x1234);
assert.equal(coalesced[1].packet.readUInt16BE(0),0x9876);
assert.equal(coalesced.filter(x=>x.hit==='INTERNATIONAL_HIT').length,1);
assert.ok(wireBodies.slice(coalesceStart).every(x=>x.body.readUInt16BE(0)===0x1234));
// Negative responses must not be shared; both callers independently resolve.
const coalesceNegative=question('coalesce-negative.example.com',1);
const coalesceNegativeOther=Buffer.from(coalesceNegative);coalesceNegativeOther.writeUInt16BE(0x9876,0);
binaryReplyOverride=q=>addressReply(q,coalesceNegative.length,3,false);
const negativeStart=wireBodies.length;
const negativePair=await Promise.all([cacheReq(daily,coalesceNegative),cacheReq(daily,coalesceNegativeOther)]);
assert.ok(negativePair.every(x=>x.hit===null && (x.packet.readUInt16BE(2)&15)===3));
assert.ok(wireBodies.slice(negativeStart).some(x=>x.body.readUInt16BE(0)===0x9876));
// A timed-out waiter remains an active upstream owner after the original finishes.
// A third caller must wait for its positive cache instead of launching another fetch.
const pendingRaceBase=question('pending-race.example.com',1);
const pendingRaceSecond=Buffer.from(pendingRaceBase);pendingRaceSecond.writeUInt16BE(0x9876,0);
const pendingRaceThird=Buffer.from(pendingRaceBase);pendingRaceThird.writeUInt16BE(0xabcd,0);
let releaseFirst,releaseSecond,notifySecond;
const secondStarted=new Promise(resolve=>{notifySecond=resolve;});
pendingRaceGate={
  first:new Promise(resolve=>{releaseFirst=resolve;}),
  second:new Promise(resolve=>{releaseSecond=resolve;}),
  secondStarted:notifySecond
};
const firstPending=cacheReq(daily,pendingRaceBase);
const secondPending=cacheReq(daily,pendingRaceSecond);
await secondStarted;
releaseFirst();
const firstFinished=await firstPending;
assert.equal(firstFinished.packet.readUInt16BE(2)&15,3);
const thirdPending=cacheReq(daily,pendingRaceThird);
await new Promise(resolve=>setTimeout(resolve,5));
releaseSecond();
const [secondFinished,thirdFinished]=await Promise.all([secondPending,thirdPending]);
assert.equal(secondFinished.packet.readUInt16BE(0),0x9876);
assert.equal(thirdFinished.packet.readUInt16BE(0),0xabcd);
assert.equal(thirdFinished.hit,'INTERNATIONAL_HIT');
pendingRaceGate=null;
// Native HTTPS replies retain their original wire records and recover from NODATA/TC.
const nativeHttps=question('native-quality.example.com',65);
const nativeRR=Buffer.from([0xc0,0x0c,0,65,0,1,0,0,0,60,0,3,0,1,0]);
attempts=0;
binaryReplyOverride=q=>{
  const p=Buffer.from(q);p.writeUInt16BE(0x8180,2);
  if(attempts++===0)return p;
  p.writeUInt16BE(1,6);return Buffer.concat([p,nativeRR]);
};
let nativeResult=await cacheReq(daily,nativeHttps);
assert.equal(attempts,2);
assert.deepEqual(nativeResult.packet.subarray(nativeHttps.length),nativeRR);
assert.equal(nativeResult.hit,null);
attempts=0;
binaryReplyOverride=q=>{
  const p=Buffer.from(q);p.writeUInt16BE(attempts++===0?0x8380:0x8180,2);
  p.writeUInt16BE(1,6);return Buffer.concat([p,nativeRR]);
};
const nativeTc=question('native-tc.example.com',65);
nativeResult=await cacheReq(daily,nativeTc);
assert.equal(attempts,2);
assert.equal(nativeResult.packet.readUInt16BE(2)&0x0200,0);
assert.deepEqual(nativeResult.packet.subarray(nativeTc.length),nativeRR);
assert.equal(nativeResult.hit,null);
const nativeCached=await cacheReq(daily,nativeHttps);
assert.equal(nativeCached.hit,'INTERNATIONAL_HIT');
const nativeCachedRR=Buffer.from(nativeCached.packet.subarray(nativeHttps.length));
assert.ok(nativeCachedRR.readUInt32BE(6)>0 && nativeCachedRR.readUInt32BE(6)<=60);
nativeCachedRR.writeUInt32BE(60,6);
assert.deepEqual(nativeCachedRR,nativeRR);
Date.now=()=>realNow()+61000;
assert.equal((await cacheReq(daily,nativeHttps)).hit,null);
Date.now=realNow;
binaryReplyOverride=null;
// An incompatible ECS answer must not win over another compatible domestic resolver.
const ecsRaceBase=question('ecs-race.example.cn',1);
let ecsRaceAttempts=0;
binaryReplyOverride=q=>{
  const p=addressReply(q,ecsRaceBase.length);
  if(ecsRaceAttempts++===0)p[p.length-1]^=1;
  return p;
};
const ecsRaceBefore=(await monitor()).ecs;
const ecsRaceStart=wireBodies.length;
const ecsRaceResult=await cacheReq(daily+'&cnEcs=on&clientIp=192.0.2.123',ecsRaceBase);
assert.equal(ecsRaceResult.packet.readUInt16BE(6),1);
assert.equal(ecsRaceResult.packet.readUInt16BE(10),0);
assert.equal(ecsRaceAttempts,2);
assert.ok(wireBodies.slice(ecsRaceStart).every(x=>x.body.length>ecsRaceBase.length));
const ecsRaceAfter=(await monitor()).ecs;
assert.equal(ecsRaceAfter.wireAccepted-ecsRaceBefore.wireAccepted,1);
assert.equal(ecsRaceAfter.wireRetries-ecsRaceBefore.wireRetries,0);
binaryReplyOverride=null;
// Upstreams must echo DNS-0x20 question casing exactly, including on the ECS path.
// The first resolver rewrites one label's case: it cannot win merely because
// its case-folded name and answer type are otherwise valid.
for(const [name,params] of [
  ['MiXeD-Case.qa.example.cn',daily+'&cnEcs=on&clientIp=192.0.2.123'],
  ['MiXeD-Case.qa.example.com',daily]
]) {
  const mixed=question(name,1);
  let caseAttempts=0;
  binaryReplyOverride=q=>{
    const reply=addressReply(q,mixed.length);
    if(caseAttempts++===0)reply[13]='m'.charCodeAt(0);
    return reply;
  };
  const outcome=await cacheReq(params,mixed);
  assert.equal(caseAttempts,2,'retry a case-changing resolver before accepting the answer');
  assert.equal(outcome.packet.readUInt16BE(0),mixed.readUInt16BE(0));
  assert.deepEqual(outcome.packet.subarray(12,mixed.length),mixed.subarray(12),
    'upstream reply must preserve the original DNS-0x20 question');
  assert.equal(outcome.packet.readUInt16BE(6),1);
  assert.equal(outcome.packet.readUInt16BE(10),0,'injected ECS OPT is not leaked');
}
binaryReplyOverride=null;
// Extended RCODE failures must retry for uncached TXT/MX as well as A records.
// A healthy second upstream must win without changing EDNS bytes or transaction ID.
for (const type of [16,15]) {
  const base=question('badvers-retry-'+type+'.example.com',type);
  const query=Buffer.concat([base,ednsPlain.subarray(-11)]);
  query.writeUInt16BE(1,10);
  let seen=0;
  binaryReplyOverride=q=>{
    const p=Buffer.from(q);
    p.writeUInt16BE(0x8180,2);
    if(seen++===0)p.writeUInt32BE(0x01000000,p.length-6);
    return p;
  };
  const result=await request('/doh',{method:'POST',headers:{'Content-Type':'application/dns-message'},body:query});
  const packet=Buffer.from(await result.arrayBuffer());
  assert.equal(seen,2,'extended RCODE must trigger a second upstream');
  assert.equal(packet.readUInt16BE(0),query.readUInt16BE(0));
  assert.equal(packet.readUInt16BE(2)&15,0);
  assert.equal(packet.readUInt16BE(10),1);
  assert.deepEqual(packet.subarray(12),query.subarray(12));
}
// When every upstream returns BADVERS, reply SERVFAIL rather than accepting BADVERS.
const monitorBase=question('monitor-badvers.example.com',16);
const monitorQuery=Buffer.concat([monitorBase,ednsPlain.subarray(-11)]);
monitorQuery.writeUInt16BE(1,10);
const monitorBefore=(await monitor()).wire.rcode;
binaryReplyOverride=q=>{
  const p=Buffer.from(q);
  p.writeUInt16BE(0x8180,2);
  p.writeUInt32BE(0x01000000,p.length-6);
  return p;
};
const monitorReply=await request('/doh',{method:'POST',headers:{'Content-Type':'application/dns-message'},body:monitorQuery});
const monitorPacket=Buffer.from(await monitorReply.arrayBuffer());
assert.equal(monitorPacket.readUInt16BE(0),monitorQuery.readUInt16BE(0));
assert.equal(monitorPacket.readUInt16BE(2)&15,2);
const monitorAfter=(await monitor()).wire.rcode;
assert.equal((monitorAfter['16']||0)-(monitorBefore['16']||0),0);
binaryReplyOverride=null;
// Keep hot entries through capacity pressure without extending their original TTL.
const lruHot=question('lru-hot.example.com',1);
const lruCold=question('lru-cold.example.com',1);
binaryReplyOverride=q=>addressReply(q,q.length);
assert.equal((await cacheReq(daily,lruHot)).hit,null);
assert.equal((await cacheReq(daily,lruCold)).hit,null);
for(let i=0;i<510;i++) await cacheReq(daily,question('lru-'+i+'.example.com',1));
assert.equal((await cacheReq(daily,lruHot)).hit,'INTERNATIONAL_HIT');
await cacheReq(daily,question('lru-overflow.example.com',1));
assert.equal((await cacheReq(daily,lruHot)).hit,'INTERNATIONAL_HIT');
assert.equal((await cacheReq(daily,lruCold)).hit,null);
Date.now=()=>realNow()+61000;
assert.equal((await cacheReq(daily,lruHot)).hit,null);
Date.now=realNow;
binaryReplyOverride=null;
// Keep A/AAAA on the conservative 100ms hedge; only cold domestic HTTPS
// uses 50ms. A fast primary must not launch a duplicate upstream request.
{
  const savedTimer=globalThis.setTimeout;
  const savedNow=Date.now;
  const delays=[];
  try {
    Date.now=()=>savedNow()+86400000; // force every prior upstream-health sample stale
    globalThis.setTimeout=(fn,ms,...args)=>{
      delays.push(ms);
      return savedTimer(fn,ms,...args);
    };
    binaryReplyOverride=q=>{
      const p=Buffer.from(q);p.writeUInt16BE(0x8180,2);p.writeUInt16BE(1,6);
      return Buffer.concat([p,nativeRR]);
    };
    const httpsStart=wireBodies.length;
    const https=await cacheReq(daily+'&cnEcs=off',question('adaptive-hedge-https.example.cn',65));
    assert.equal(https.packet.readUInt16BE(6),1);
    assert.equal(wireBodies.length-httpsStart,1,'fast domestic HTTPS primary must not duplicate upstream fetch');
    assert.ok(delays.includes(50),'cold domestic HTTPS uses the 50ms hedge');
    delays.length=0;
    binaryReplyOverride=q=>addressReply(q,q.length);
    const start=wireBodies.length;
    const result=await cacheReq(daily+'&cnEcs=off',question('adaptive-hedge.example.cn',1));
    assert.equal(result.packet.readUInt16BE(6),1);
    assert.equal(wireBodies.length-start,1,'fast domestic A primary must not duplicate upstream fetch');
    assert.ok(delays.includes(100),'domestic A keeps the 100ms hedge');
    delays.length=0;
    binaryReplyOverride=q=>addressReply(q,q.length);
    const intlStart=wireBodies.length;
    const intl=await cacheReq(daily,question('adaptive-hedge.example.com',1));
    assert.equal(intl.packet.readUInt16BE(6),1);
    assert.equal(wireBodies.length-intlStart,1);
    assert.ok(delays.includes(100),'international hedge remains unchanged');
  } finally {
    Date.now=savedNow;
    globalThis.setTimeout=savedTimer;
    binaryReplyOverride=null;
  }
}
// Domestic native HTTPS records use the same positive-only, TTL-aged cache.
{
  const base=question('native-cache.example.cn',65);
  const path=daily+'&cnEcs=off';
  const saved=Date.now;
  const start=saved();
  try {
    Date.now=()=>start;
    binaryReplyOverride=q=>{
      const p=Buffer.from(q);
      p.writeUInt16BE(0x8180,2);p.writeUInt16BE(1,6);
      return Buffer.concat([p,nativeRR]);
    };
    const first=await cacheReq(path,base);
    assert.equal(first.hit,null);
    const before=wireBodies.length;
    Date.now=()=>start+10000;
    const repeat=Buffer.from(base);repeat.writeUInt16BE(0xabcd,0);
    const second=await cacheReq(path,repeat);
    assert.equal(second.hit,'DOMESTIC_HIT');
    assert.equal(wireBodies.length,before);
    assert.equal(second.packet.readUInt16BE(0),0xabcd);
    assert.equal(second.packet.readUInt32BE(base.length+6),50);
    const restored=Buffer.from(second.packet.subarray(base.length));
    restored.writeUInt32BE(60,6);
    assert.deepEqual(restored,nativeRR);
    Date.now=()=>start+61000;
    assert.equal((await cacheReq(path,base)).hit,null);
    const negative=question('native-negative.example.cn',65);
    binaryReplyOverride=q=>{const p=Buffer.from(q);p.writeUInt16BE(0x8180,2);return p;};
    assert.equal((await cacheReq(path,negative)).hit,null);
    assert.equal((await cacheReq(path,negative)).hit,null);
  } finally {Date.now=saved;binaryReplyOverride=null;}
}
// Cache admission diagnostics are fixed categories and do not expose query keys.
{
  const path=daily+'&cnEcs=off';
  const base=question('cache-admission.example.cn',1);
  async function fetchWire(body){
    return request('/ech?'+path,{method:'POST',headers:{'Content-Type':'application/dns-message'},body});
  }
  async function status(body){
    const response=await fetchWire(body);
    return response.headers.get('X-DNS-Cache-Status');
  }
  try {
    binaryReplyOverride=q=>addressReply(q,q.length);
    assert.equal(await status(base),'stored');
    assert.equal(await status(base),'hit');
    const cd=question('cache-admission-cd.example.cn',1);cd.writeUInt16BE(0x0110,2);
    assert.equal(await status(cd),'bypass-query');
    const empty=question('cache-admission-empty.example.cn',1);
    binaryReplyOverride=q=>{const p=Buffer.from(q);p.writeUInt16BE(0x8180,2);return p;};
    assert.equal(await status(empty),'reject-empty');
    const ad=question('cache-admission-ad.example.cn',1);
    binaryReplyOverride=q=>{const p=addressReply(q,q.length);p.writeUInt16BE(p.readUInt16BE(2)|0x0020,2);return p;};
    assert.equal(await status(ad),'reject-ad');
    const opt=question('cache-admission-opt.example.cn',1);
    binaryReplyOverride=q=>{
      const p=addressReply(q,q.length);
      p.writeUInt16BE(p.readUInt16BE(10)+1,10);
      return Buffer.concat([p,Buffer.from([0,0,41,4,208,0,0,0,0,0,0])]);
    };
    const first=await fetchWire(opt);
    const firstPacket=Buffer.from(await first.arrayBuffer());
    assert.equal(first.headers.get('X-DNS-Cache-Status'),'stored');
    assert.equal(firstPacket.readUInt16BE(10),0,'unrequested empty OPT is stripped from first response');
    const second=await fetchWire(opt);
    assert.equal(second.headers.get('X-Cache'),'DOMESTIC_HIT');
    const secondPacket=Buffer.from(await second.arrayBuffer());
    assert.equal(secondPacket.readUInt16BE(10),0,'cache hit preserves canonical no-OPT response');
    const optData=question('cache-admission-opt-data.example.cn',1);
    binaryReplyOverride=q=>{
      const p=addressReply(q,q.length);
      p.writeUInt16BE(1,10);
      return Buffer.concat([p,Buffer.from([0,0,41,4,208,0,0,0,0,0,4,0,8,0,0])]);
    };
    assert.equal(await status(optData),'reject-opt-data');
  } finally {binaryReplyOverride=null;}
}
// Positive responses with safe authority NS records are cached and all RR TTLs age.
{
  const path=daily+'&cnEcs=off';
  const domain='cache-authority.example.cn';
  const query=question(domain,1);
  const realNow=Date.now, start=realNow();
  try {
    Date.now=()=>start;
    binaryReplyOverride=q=>{
      const p=addressReply(q,q.length);
      p.writeUInt16BE(1,8);
      return Buffer.concat([p,Buffer.from([0xc0,0x0c,0,2,0,1,0,0,0,60,0,2,0xc0,0x0c])]);
    };
    const first=await request('/ech?'+path,{method:'POST',headers:{'Content-Type':'application/dns-message'},body:query});
    const firstPacket=Buffer.from(await first.arrayBuffer());
    const nsTtlOffset=query.length+16+6;
    assert.equal(first.headers.get('X-DNS-Cache-Status'),'stored');
    assert.equal(firstPacket.readUInt32BE(nsTtlOffset),60);
    Date.now=()=>start+5000;
    const second=await request('/ech?'+path,{method:'POST',headers:{'Content-Type':'application/dns-message'},body:query});
    const secondPacket=Buffer.from(await second.arrayBuffer());
    assert.equal(second.headers.get('X-Cache'),'DOMESTIC_HIT');
    assert.equal(secondPacket.readUInt32BE(query.length+6),55,'answer TTL ages on hit');
    assert.equal(secondPacket.readUInt32BE(nsTtlOffset),55,'authority TTL ages on hit');
  } finally {Date.now=realNow;binaryReplyOverride=null;}
}
// SOA-bounded negative caching is restricted to exact domestic AAAA/HTTPS queries.
{
  const path=daily+'&cnEcs=off';
  const saved=Date.now,start=saved();
  const name=value=>Buffer.concat([...value.split('.').map(label=>Buffer.concat([Buffer.from([label.length]),Buffer.from(label)])),Buffer.from([0])]);
  const rr=(owner,type,ttl,rdata)=>{
    const h=Buffer.alloc(10);h.writeUInt16BE(type,0);h.writeUInt16BE(1,2);h.writeUInt32BE(ttl,4);h.writeUInt16BE(rdata.length,8);
    return Buffer.concat([owner,h,rdata]);
  };
  function reply(q,{zone='example.cn',minimum=20,soaTtl=90,cname=true,loop=false,code=0,bad=false}={}){
    const p=Buffer.from(q);p.writeUInt16BE(0x8180|code,2);p.writeUInt16BE(cname?1:0,6);p.writeUInt16BE(1,8);p.writeUInt16BE(0,10);
    const target=loop?Buffer.from([0xc0,0x0c]):name('alias.example.cn');
    const soaFields=Buffer.alloc(20);soaFields.writeUInt32BE(minimum,16);
    const data=Buffer.concat([name('ns.example.cn'),name('hostmaster.example.cn'),soaFields]);
    return Buffer.concat([p,...(cname?[rr(Buffer.from([0xc0,0x0c]),5,60,target)]:[]),rr(name(zone),6,soaTtl,bad?data.subarray(0,-1):data)]);
  }
  async function read(q,params=path){
    const response=await request('/ech?'+params,{method:'POST',headers:{'Content-Type':'application/dns-message'},body:q});
    return {status:response.headers.get('X-DNS-Cache-Status'),packet:Buffer.from(await response.arrayBuffer())};
  }
  try{
    Date.now=()=>start;
    const q=question('negative-soa.example.cn',28);
    binaryReplyOverride=b=>reply(b);
    const first=await read(q);assert.equal(first.status,'negative-stored');
    const before=wireBodies.length;
    Date.now=()=>start+5000;
    const next=Buffer.from(q);next.writeUInt16BE(0xabcd,0);
    const hit=await read(next);assert.equal(hit.status,'negative-hit');
    assert.equal(wireBodies.length,before);
    assert.equal(hit.packet.readUInt16BE(0),0xabcd);
    assert.equal(hit.packet.readUInt16BE(6),1);assert.equal(hit.packet.readUInt16BE(8),1);
    assert.equal(hit.packet.readUInt32BE(q.length+6),55,'CNAME TTL ages');
    const soaOffset=q.length+12+name('alias.example.cn').length+name('example.cn').length+4;
    assert.equal(hit.packet.readUInt32BE(soaOffset),15,'SOA TTL bounded by MINIMUM and elapsed age');
    Date.now=()=>start+20000;
    assert.equal((await read(q)).status,'negative-stored','negative entry expires at SOA minimum');
    const https=question('negative-https.example.cn',65);
    binaryReplyOverride=b=>reply(b,{cname:false,minimum:120,soaTtl:80});
    assert.equal((await read(https)).status,'negative-stored');
    Date.now=()=>start+25000;
    const capped=await read(https);assert.equal(capped.status,'negative-hit');
    assert.equal(capped.packet.readUInt32BE(https.length+name('example.cn').length+4),25);
    for(const [label,opts] of [['zone',{zone:'unrelated.cn'}],['loop',{loop:true}],['zero',{minimum:0}],['bad',{bad:true}],['nxdomain',{code:3}]]){
      const probe=question('negative-'+label+'.example.cn',28);
      binaryReplyOverride=b=>reply(b,opts);
      assert.notEqual((await read(probe)).status,'negative-stored',label);
      assert.notEqual((await read(probe)).status,'negative-hit',label);
    }
    binaryReplyOverride=b=>reply(b,{cname:false});
    const intl=question('negative-intl.example.com',28);
    assert.notEqual((await read(intl,daily)).status,'negative-stored');
    const a=question('negative-a.example.cn',1);
    assert.notEqual((await read(a)).status,'negative-stored');
    // A cached non-ECS negative must not be reused for a mainland auto-ECS query.
    const regional=question('negative-regional.example.cn',28);
    binaryReplyOverride=b=>reply(b.subarray(0,regional.length),{cname:false});
    assert.equal((await read(regional)).status,'negative-stored');
    const regionalRead=async(country,ip)=>{
      const req=new Request('https://resolver.example/ech?'+daily+'&cnEcs=auto',{
        method:'POST',headers:{'Content-Type':'application/dns-message','CF-Connecting-IP':ip},body:regional});
      Object.defineProperty(req,'cf',{value:{country}});
      return worker.fetch(req,env,ctx);
    };
    const mainlandStart=wireBodies.length;
    for(let i=0;i<2;i++){
      const result=await regionalRead('CN','192.0.2.123');
      assert.notEqual(result.headers.get('X-DNS-Cache-Status'),'negative-hit');
      assert.notEqual(result.headers.get('X-DNS-Cache-Status'),'negative-stored');
      assert.equal(result.headers.get('X-Cache'),null);
      assert.equal(Buffer.from(await result.arrayBuffer()).readUInt16BE(10),0);
    }
    assert.ok(wireBodies.slice(mainlandStart).some(x=>x.body.subarray(-11).toString('hex')==='0008000700011800c00002'));
    assert.equal((await regionalRead('US','192.0.2.123')).headers.get('X-DNS-Cache-Status'),'negative-hit');
  } finally {Date.now=saved;binaryReplyOverride=null;}
}
// Regression tests for optimization and hardening changes.
{
  // 1. Blocked address families must not trigger unused upstream hint queries.
  const beforeSkip = calls.length;
  await apiAnswer('skip-v6.example', 'HTTPS', 'enhance=rule&rules=' + encodeURIComponent('skip-v6.example:-noAAAA'));
  assert.equal(calls.slice(beforeSkip).some(c => {
    const u = new URL(c);
    return u.searchParams.get('name') === 'skip-v6.example' && u.searchParams.get('type') === '28';
  }), false, 'noAAAA rule must skip upstream AAAA hint fetch');
  const beforeSkip4 = calls.length;
  await apiAnswer('skip-v4.example', 'HTTPS', 'enhance=rule&rules=' + encodeURIComponent('skip-v4.example:-noA'));
  assert.equal(calls.slice(beforeSkip4).some(c => {
    const u = new URL(c);
    return u.searchParams.get('name') === 'skip-v4.example' && u.searchParams.get('type') === '1';
  }), false, 'noA rule must skip upstream A hint fetch');
  const beforeCfSkip = calls.length;
  await apiAnswer('cloudflare.com', 'HTTPS', 'enhance=off&nocf6=true&cf=cf-skip.example');
  assert.equal(calls.slice(beforeCfSkip).some(c => {
    const u = new URL(c);
    return u.searchParams.get('name') === 'cf-skip.example' && u.searchParams.get('type') === '28';
  }), false, 'nocf6=true must skip CF domain AAAA resolution');

  // 2. IPv6 /128 prefix and unaligned prefix stay strictly within the prefix boundary.
  const host128 = await apiAnswer('ipv6-128.example', 'AAAA', 'enhance=rule&rules=' + encodeURIComponent('ipv6-128.example:2001:db8:abcd:ef00::1/128-noA'));
  assert.deepEqual(host128.answers, ['2001:db8:abcd:ef00::1']);
  const host127 = await apiAnswer('ipv6-127.example', 'AAAA', 'enhance=rule&rules=' + encodeURIComponent('ipv6-127.example:2001:db8:abcd:ef00::1/127-noA'));
  assert.deepEqual(host127.answers, ['2001:db8:abcd:ef00::']);
  const unaligned64 = await apiAnswer('ipv6-unaligned.example', 'AAAA', 'enhance=rule&rules=' + encodeURIComponent('ipv6-unaligned.example:2001:db8:abcd:ef00::1234/64-noA'));
  assert.ok(unaligned64.answers.length > 0 && unaligned64.answers.every(ip => ip.startsWith('2001:db8:abcd:ef00:') && ip !== '2001:db8:abcd:ef00::1234'));

  // 3. Timing-safe /log auth rejects missing, same-length wrong, and different-length wrong tokens.
  const adminEnv = { DOH_ADMIN_TOKEN: 'secret-token' };
  for (const hdr of [{}, { Authorization: 'Bearer secret-tokeX' }, { Authorization: 'Bearer short' }, { Authorization: 'Basic secret-token' }]) {
    assert.equal((await request('/log', { headers: hdr }, adminEnv)).status, 404);
  }
  assert.equal((await request('/log', { headers: { Authorization: 'Bearer secret-token' } }, adminEnv)).status, 200);

  // 4. Malformed RFC3597 alpn/ipv4hint/ipv6hint lengths are rejected rather than truncated.
  const realFetchForRfc = globalThis.fetch;
  try {
    globalThis.fetch = async (input, init) => {
      const u = new URL(String(input));
      const host = u.searchParams.get('name');
      if (host?.startsWith('rfc3597-malformed-') && Number(u.searchParams.get('type')) === 65) {
        const payloads = {
          // alpn length=0 (invalid zero-length protocol ID)
          'rfc3597-malformed-alpn-zero.example': '000100000100010000050003010203',
          // alpn claims 5 bytes, only 2 remain
          'rfc3597-malformed-alpn-trunc.example': '0001000001000305683300050003010203',
          // ipv4hint length 5 (not divisible by 4)
          'rfc3597-malformed-v4.example': '00010000040005c00002010000050003010203',
          // ipv6hint length 15 (not divisible by 16)
          'rfc3597-malformed-v6.example': '0001000006000f20010db8000000000000000000000000050003010203'
        };
        const hex = payloads[host];
        return Response.json({ Status: 0, Question: [{ name: host + '.', type: 65 }],
          Answer: [{ name: host, type: 65, TTL: 45, data: '\\# ' + (hex.length / 2) + ' ' + hex }] });
      }
      return realFetchForRfc(input, init);
    };
    for (const host of ['rfc3597-malformed-alpn-zero.example', 'rfc3597-malformed-alpn-trunc.example', 'rfc3597-malformed-v4.example', 'rfc3597-malformed-v6.example']) {
      const value = await apiAnswer('cloudflare.com', 'HTTPS', 'enhance=off&ech=' + host);
      assert.ok(!value.ech, 'malformed RFC3597 param must reject record: ' + host);
    }
  } finally {
    globalThis.fetch = realFetchForRfc;
  }

  // 5. High-bit SOA minimum must be treated as zero and never negative-cached.
  const nameEnc = value => Buffer.concat([...value.split('.').map(l => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])), Buffer.from([0])]);
  const highBitSoaQuery = question('negative-highbit-soa.example.cn', 28);
  binaryReplyOverride = q => {
    const p = Buffer.from(q); p.writeUInt16BE(0x8180, 2); p.writeUInt16BE(0, 6); p.writeUInt16BE(1, 8); p.writeUInt16BE(0, 10);
    const fields = Buffer.alloc(20); fields.writeUInt32BE(0x80000010, 16);
    const rdata = Buffer.concat([nameEnc('ns.example.cn'), nameEnc('hostmaster.example.cn'), fields]);
    const h = Buffer.alloc(10); h.writeUInt16BE(6, 0); h.writeUInt16BE(1, 2); h.writeUInt32BE(60, 4); h.writeUInt16BE(rdata.length, 8);
    return Buffer.concat([p, nameEnc('example.cn'), h, rdata]);
  };
  const highBitResp = await request('/ech?enhance=balanced&cnEcs=off', { method: 'POST', headers: { 'Content-Type': 'application/dns-message' }, body: highBitSoaQuery });
  assert.notEqual(highBitResp.headers.get('X-DNS-Cache-Status'), 'negative-stored');
  binaryReplyOverride = null;

  // 6. Hedged race aborts losing upstream fetch without recording a fake failure.
  const savedFetchForAbort = globalThis.fetch;
  let abortedCount = 0;
  let raceSeen = 0;
  try {
    const beforeAbortMetrics = await monitor();
    const firstKey = beforeAbortMetrics.upstreams;
    globalThis.fetch = async (input, init = {}) => {
      if (init.method === 'POST' && init.body && Buffer.from(init.body).includes(Buffer.from('hedge-abort'))) {
        if (raceSeen++ === 0) {
          return new Promise((resolve, reject) => {
            init.signal?.addEventListener('abort', () => {
              abortedCount++;
              reject(new DOMException('Aborted', 'AbortError'));
            }, { once: true });
          });
        }
        const reply = Buffer.from(init.body);
        reply.writeUInt16BE(0x8180, 2); reply.writeUInt16BE(1, 6);
        const rr = Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 77]);
        return new Response(Buffer.concat([reply, rr]), { headers: { 'Content-Type': 'application/dns-message' } });
      }
      return savedFetchForAbort(input, init);
    };
    const abortResp = await request('/ech?enhance=balanced&cnEcs=off', {
      method: 'POST', headers: { 'Content-Type': 'application/dns-message' }, body: question('hedge-abort.example.cn', 1)
    });
    assert.equal(abortResp.status, 200);
    assert.equal(Buffer.from(await abortResp.arrayBuffer()).readUInt16BE(6), 1);
    assert.equal(abortedCount, 1, 'losing hedged upstream must be aborted');
    const afterAbortMetrics = await monitor();
    const prevFailed = firstKey.reduce((n, u) => n + u.failed, 0);
    const nextFailed = afterAbortMetrics.upstreams.reduce((n, u) => n + u.failed, 0);
    assert.equal(nextFailed, prevFailed, 'aborted losing upstream must not be counted as failed');
  } finally {
    globalThis.fetch = savedFetchForAbort;
  }

  // 7. Truncated DNS question label does not throw RangeError.
  const truncatedLabel = Buffer.alloc(16);
  truncatedLabel.writeUInt16BE(0x2222, 0);
  truncatedLabel.writeUInt16BE(0x0100, 2);
  truncatedLabel.writeUInt16BE(1, 4);
  truncatedLabel[12] = 60; // claims 60 bytes when only 3 remain
  const truncResp = await request('/ech', { method: 'POST', headers: { 'Content-Type': 'application/dns-message' }, body: truncatedLabel });
  assert.equal(truncResp.status, 200);

  // 8. scheduled() does not issue a duplicate non-ECH cloudflare-ech.com HTTPS warmup query.
  const savedFetchForCron = globalThis.fetch;
  try {
    globalThis.fetch = async (input, init) => {
      const u = new URL(String(input));
      if (u.searchParams.get('name') === 'cloudflare-ech.com' && u.searchParams.get('type') === '65') {
        calls.push(u.href);
        return Response.json({ Status: 0, Question: [{ name: 'cloudflare-ech.com.', type: 65 }],
          Answer: [{ name: 'cloudflare-ech.com', type: 65, TTL: 600, data: '1 . alpn=h2 ech=AAECAw==' }] });
      }
      return savedFetchForCron(input, init);
    };
    const warmTasks = [];
    await worker.scheduled({}, {}, { waitUntil(p) { warmTasks.push(Promise.resolve(p).catch(() => {})); } });
    await Promise.all(warmTasks);
    const beforeCron = calls.length;
    const tasks = [];
    await worker.scheduled({}, {}, { waitUntil(p) { tasks.push(Promise.resolve(p).catch(() => {})); } });
    await Promise.all(tasks);
    const cronEchCalls = calls.slice(beforeCron).filter(c => {
      const u = new URL(c);
      return u.searchParams.get('name') === 'cloudflare-ech.com' && u.searchParams.get('type') === '65';
    });
    assert.equal(cronEchCalls.length, 0, 'warmed cloudflare-ech.com ECH must not be queried redundantly in scheduled()');
  } finally {
    globalThis.fetch = savedFetchForCron;
  }
}
console.log('Doh-ECH smoke tests passed (including record-type hedge, DNS cache TTL, authority aging, Meta ECH and ECS)');
