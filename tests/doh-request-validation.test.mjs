import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('../_worker.js', import.meta.url), 'utf8');
function section(start, end) {
    const a = source.indexOf(start), b = source.indexOf(end, a + start.length);
    assert.ok(a >= 0 && b > a, 'expected Worker function boundaries');
    return source.slice(a, b);
}
const wireParser = section('function inspectDnsWire(', 'async function forwardQuery(');
const handlerSource = section('async function handleDoHRequest(', '// ===================== DNS 查询入口');
const valid = Buffer.from('000001000001000000000000076578616d706c6503636f6d0000010001', 'hex');
const wireUrl = (bytes) => 'https://example.test/ech?dns=' + Buffer.from(bytes).toString('base64url');
function harness() {
    const calls = { config: 0, subscription: 0, resolve: 0, forward: 0 };
    const handler = runInNewContext(wireParser + '\n' + handlerSource + '\nhandleDoHRequest', {
        URL, Response, Uint8Array, DataView, atob,
        json: (value, status) => Response.json(value, { status }),
        readLimitedDnsBody: req => req.arrayBuffer(),
        buildConfig: () => { calls.config++; return { enhance: 'off' }; },
        applySubConfig: async () => { calls.subscription++; },
        handleDnsQuery: async () => { calls.resolve++; return new Response(null, { status: 200 }); },
        forwardQuery: async (buf) => { calls.forward++; return new Response(buf); },
        dnsResponse: buf => new Response(buf),
    });
    return { calls, invoke: (req, inject = true) => handler(req, inject, {}, '', {}) };
}
const post = (bytes, type = 'application/dns-message') => new Request('https://example.test/ech', {
    method: 'POST', headers: { 'Content-Type': type }, body: bytes,
});
test('invalid GET and POST requests perform no policy, subscription or upstream work', async () => {
    const truncated = valid.subarray(0, valid.length - 1);
    const response = Buffer.from(valid); response[2] |= 0x80;
    for (const req of [
        new Request('https://example.test/ech?sub=https://example.net/list'),
        new Request(wireUrl(truncated)),
        new Request(wireUrl(response)),
        post(Buffer.alloc(12)),
        post(truncated),
        post(valid, 'text/plain'),
    ]) {
        const { invoke, calls } = harness();
        assert.ok([400, 415].includes((await invoke(req)).status));
        assert.deepEqual(calls, { config: 0, subscription: 0, resolve: 0, forward: 0 });
    }
});
test('valid GET and POST retain injection and subscription processing', async () => {
    for (const req of [new Request(wireUrl(valid)), post(valid)]) {
        const { invoke, calls } = harness();
        assert.equal((await invoke(req)).status, 200);
        assert.deepEqual(calls, { config: 1, subscription: 1, resolve: 1, forward: 0 });
    }
});
test('plain DoH skips configuration and subscriptions for valid wire queries', async () => {
    const { invoke, calls } = harness();
    const response = await invoke(post(valid), false);
    assert.equal(response.status, 200);
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), valid);
    assert.deepEqual(calls, { config: 0, subscription: 0, resolve: 0, forward: 1 });
});
