import { test } from 'node:test';
import assert from 'node:assert/strict';
import { botDefector, claimedBot, verifyBot } from '../src/index.js';

const GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
const req = (ip, ua) => ({ url: '/', socket: { remoteAddress: ip }, headers: { 'user-agent': ua } });
const res = () => ({ headers: {}, setHeader(k, v) { this.headers[k.toLowerCase()] = v; }, end(b) { this.body = b; this.done?.(); } });

// A fake resolver: 66.249.66.1 is Googlebot, 203.0.113.5 claims a Google name it doesn't own.
const ptr = { '66.249.66.1': ['crawl-66-249-66-1.googlebot.com'], '203.0.113.5': ['crawl-1.googlebot.com'], '198.51.100.2': ['host.example.net'] };
const fwd = { 'crawl-66-249-66-1.googlebot.com': ['66.249.66.1'], 'crawl-1.googlebot.com': ['66.249.66.99'] };
let reverseCalls = 0;
const resolver = {
  reverse: async (ip) => { reverseCalls++; if (!ptr[ip]) throw new Error('ENOTFOUND'); return ptr[ip]; },
  lookup: async (host) => (fwd[host] ?? []).map((address) => ({ address })),
};

function send(mw, r) {
  return new Promise((resolve) => {
    const out = res();
    out.done = () => resolve(out);
    mw(r, out, () => resolve({ next: true }));
  });
}

test('claimedBot names the search engine a user agent claims to be', () => {
  assert.equal(claimedBot(GOOGLEBOT), 'googlebot');
  assert.equal(claimedBot('Mozilla/5.0 (compatible; bingbot/2.0)'), 'bingbot');
  assert.equal(claimedBot('Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp)'), 'slurp');
  assert.equal(claimedBot('Mozilla/5.0 Chrome/141'), null);
});

test('verifyBot needs a matching reverse name that resolves back to the IP', async () => {
  assert.equal(await verifyBot('66.249.66.1', 'googlebot', resolver), true);
  assert.equal(await verifyBot('::ffff:66.249.66.1', 'googlebot', resolver), true);
  assert.equal(await verifyBot('203.0.113.5', 'googlebot', resolver), false);
  assert.equal(await verifyBot('198.51.100.2', 'googlebot', resolver), false);
  assert.equal(await verifyBot('192.0.2.1', 'googlebot', resolver), false);
  assert.equal(await verifyBot('66.249.66.1', 'bingbot', resolver), false);
});

test('verifyBots lets the real Googlebot through and blocks fakes', async () => {
  const reasons = [];
  const mw = botDefector({ verifyBots: resolver, rateLimit: false, onBlock: (v) => reasons.push(v.reason) });
  assert.deepEqual(await send(mw, req('66.249.66.1', GOOGLEBOT)), { next: true });
  const fake = await send(mw, req('198.51.100.2', GOOGLEBOT));
  assert.equal(fake.statusCode, 403);
  assert.deepEqual(reasons, ['fake bot: googlebot']);
  assert.equal(mw.check(req('198.51.100.2', GOOGLEBOT)).reason, 'fake bot: googlebot');
});

test('verifyBots caches lookups and leaves other visitors alone', async () => {
  reverseCalls = 0;
  const mw = botDefector({ verifyBots: resolver, rateLimit: false });
  await Promise.all([send(mw, req('66.249.66.1', GOOGLEBOT)), send(mw, req('66.249.66.1', GOOGLEBOT))]);
  await send(mw, req('66.249.66.1', GOOGLEBOT));
  assert.equal(reverseCalls, 1);
  await send(mw, req('198.51.100.2', 'Mozilla/5.0 Chrome/141'));
  assert.equal(reverseCalls, 1);
});

test('without verifyBots a Googlebot user agent is not checked', async () => {
  const mw = botDefector({ rateLimit: false });
  assert.deepEqual(await send(mw, req('198.51.100.2', GOOGLEBOT)), { next: true });
});

test('verifyBot fails a DNS check that takes longer than timeoutMs', async () => {
  const slow = { reverse: () => new Promise(() => {}), lookup: resolver.lookup };
  const start = Date.now();
  assert.equal(await verifyBot('66.249.66.1', 'googlebot', { ...slow, timeoutMs: 50 }), false);
  assert.ok(Date.now() - start < 1000);
  assert.equal(await verifyBot('66.249.66.1', 'googlebot', { ...resolver, timeoutMs: 50 }), true);
});

test('a request from a bot whose DNS hangs is blocked after the timeout', async () => {
  const mw = botDefector({ rateLimit: false, verifyBots: { reverse: () => new Promise(() => {}), lookup: resolver.lookup, timeoutMs: 50 } });
  const out = await send(mw, req('192.0.2.9', GOOGLEBOT));
  assert.equal(out.statusCode, 403);
});

test('verifyBot checks Yahoo Slurp against crawl.yahoo.net', async () => {
  const yahoo = {
    reverse: async (ip) => ({ '74.6.168.1': ['b1.crawl.yahoo.net'], '203.0.113.7': ['slurp.example.net'] })[ip] ?? [],
    lookup: async (host) => (host === 'b1.crawl.yahoo.net' ? [{ address: '74.6.168.1' }] : []),
  };
  assert.equal(await verifyBot('74.6.168.1', 'slurp', yahoo), true);
  assert.equal(await verifyBot('203.0.113.7', 'slurp', yahoo), false);
});
