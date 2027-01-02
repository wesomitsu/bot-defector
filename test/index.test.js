import { test } from 'node:test';
import assert from 'node:assert/strict';
import { botDefector, clientIp } from '../src/index.js';

const CHROME = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/141.0 Safari/537.36';
const req = (ip, ua = CHROME, headers = {}, url = '/') => ({ url, socket: { remoteAddress: ip }, headers: { 'user-agent': ua, ...headers } });
function res() {
  return {
    headers: {},
    setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
    end(body) { this.body = body; },
  };
}

test('passes normal visitors to next()', () => {
  const mw = botDefector();
  let called = false;
  mw(req('1.2.3.4'), res(), () => (called = true));
  assert.ok(called);
});

test('blocks bad user agents and blocked IPs with 403', () => {
  const blocked = [];
  const mw = botDefector({ blockIps: ['203.0.113.0/24'], onBlock: (v) => blocked.push(v.reason) });
  const r1 = res();
  mw(req('1.2.3.4', 'curl/8.5'), r1);
  assert.equal(r1.statusCode, 403);
  const r2 = res();
  mw(req('203.0.113.9'), r2);
  assert.equal(r2.statusCode, 403);
  assert.deepEqual(blocked, ['blocked agent: curl', 'blocked IP']);
});

test('allowIps skip every check', () => {
  const mw = botDefector({ allowIps: ['10.0.0.0/8'], blockIps: ['10.0.0.0/8'] });
  assert.equal(mw.check(req('10.1.1.1', 'curl/8')), null);
});

test('rate limits with 429 and Retry-After', () => {
  const mw = botDefector({ rateLimit: { limit: 2, windowMs: 60_000 } });
  mw(req('5.5.5.5'), res());
  mw(req('5.5.5.5'), res());
  const r = res();
  mw(req('5.5.5.5'), r);
  assert.equal(r.statusCode, 429);
  assert.equal(r.headers['retry-after'], 60);
});

test('features can be turned off', () => {
  const mw = botDefector({ userAgents: false, rateLimit: false });
  for (let i = 0; i < 500; i++) assert.equal(mw.check(req('6.6.6.6', 'curl/8')), null);
});

test('only trusts X-Forwarded-For when told to', () => {
  const r = req('127.0.0.1', CHROME, { 'x-forwarded-for': '198.51.100.7, 10.0.0.1' });
  assert.equal(clientIp(r), '127.0.0.1');
  assert.equal(clientIp(r, true), '10.0.0.1');
  assert.equal(clientIp(r, 2), '198.51.100.7');
  assert.equal(clientIp(r, 5), '198.51.100.7');
  assert.equal(clientIp(req('127.0.0.1'), true), '127.0.0.1');
});

test('reads the client IP from a named header', () => {
  const r = req('127.0.0.1', CHROME, { 'cf-connecting-ip': ' 198.51.100.7 ', 'x-forwarded-for': '6.6.6.6' });
  assert.equal(clientIp(r, 'CF-Connecting-IP'), '198.51.100.7');
  assert.equal(clientIp(req('127.0.0.1', CHROME, { 'x-real-ip': '[2001:db8::1]:443' }), 'x-real-ip'), '2001:db8::1');
  assert.equal(clientIp(req('127.0.0.1'), 'cf-connecting-ip'), '127.0.0.1');

  const mw = botDefector({ trustProxy: 'cf-connecting-ip', blockIps: ['198.51.100.7'] });
  assert.equal(mw.check(r).reason, 'blocked IP');
});

test('drops a port proxies add to X-Forwarded-For', () => {
  const ip = (xff) => clientIp(req('127.0.0.1', CHROME, { 'x-forwarded-for': xff }), true);
  assert.equal(ip('203.0.113.7:51234'), '203.0.113.7');
  assert.equal(ip('[2001:db8::1]:443'), '2001:db8::1');
  assert.equal(ip('[2001:db8::1]'), '2001:db8::1');
  assert.equal(ip('2001:db8::1'), '2001:db8::1');

  const defend = botDefector({ trustProxy: true, rateLimit: { limit: 1, windowMs: 60_000 } });
  assert.equal(defend.check(req('127.0.0.1', CHROME, { 'x-forwarded-for': '203.0.113.7:1000' })), null);
  assert.equal(defend.check(req('127.0.0.1', CHROME, { 'x-forwarded-for': '203.0.113.7:1001' })).status, 429);
});

test('a faked X-Forwarded-For entry can not dodge limits or claim an allowed IP', () => {
  // The proxy appends the real client (6.6.6.6) after whatever the client sent.
  const spoofed = (fake) => req('127.0.0.1', CHROME, { 'x-forwarded-for': `${fake}, 6.6.6.6` });
  const mw = botDefector({ trustProxy: true, allowIps: ['10.0.0.0/8'], rateLimit: { limit: 2, windowMs: 60_000 } });
  assert.equal(mw.check(spoofed('10.0.0.1')), null);
  assert.equal(mw.check(spoofed('1.1.1.1')), null);
  assert.equal(mw.check(spoofed('2.2.2.2'))?.status, 429);
});

test('a trap path bans the IP for every later request', () => {
  const mw = botDefector();
  assert.equal(mw.check(req('7.7.7.7', CHROME, {}, '/wp-login.php?x=1')).reason, 'trap: /wp-login.php');
  assert.equal(mw.check(req('7.7.7.7', CHROME, {}, '/')).reason, 'banned');
  assert.equal(mw.check(req('8.8.8.8', CHROME, {}, '/')), null);
  mw.unban('7.7.7.7');
  assert.equal(mw.check(req('7.7.7.7', CHROME, {}, '/')), null);
});

test('traps catch encoded and doubled-slash variants', () => {
  for (const url of ['/%2Eenv', '//wp-login.php', '/wp-login%2ephp?x', '/.GIT//config', 'http://example.com/.env', 'HTTPS://example.com:443//wp-admin/x?y']) {
    assert.equal(botDefector().check(req('7.7.7.8', CHROME, {}, url))?.status, 403, url);
  }
  assert.equal(botDefector().check(req('7.7.7.8', CHROME, {}, '/%E0%A4%A')), null);
});

test('traps catch dot-segment variants', () => {
  for (const url of ['/assets/../.env', '/./wp-login.php', '/%2e%2e/.git/config', '/a/b/../../wp-admin/x', '/../../.env']) {
    assert.equal(botDefector().check(req('7.7.7.10', CHROME, {}, url))?.status, 403, url);
  }
  for (const url of ['/.env/..', '/wp-admin-docs/./x', '/blog/..env']) {
    assert.equal(botDefector().check(req('7.7.7.10', CHROME, {}, url)), null, url);
  }
});

test('traps cover the paths under them, not lookalike names', () => {
  for (const url of ['/wp-admin/setup-config.php', '/phpmyadmin/index.php?x', '/WP-ADMIN//install.php']) {
    assert.equal(botDefector().check(req('7.7.7.9', CHROME, {}, url))?.status, 403, url);
  }
  for (const url of ['/wp-administrator', '/blog/wp-admin', '/.envelope', '/']) {
    assert.equal(botDefector().check(req('7.7.7.9', CHROME, {}, url)), null, url);
  }
});

test('RegExp traps match the decoded, lowercased path', () => {
  const mw = botDefector({ traps: [/\.php$/, '/.env'] });
  assert.equal(mw.check(req('9.9.9.1', CHROME, {}, '/old/Setup.PHP?a=1')).status, 403);
  assert.equal(mw.check(req('9.9.9.1')).reason, 'banned');
  assert.equal(mw.check(req('9.9.9.2', CHROME, {}, '/%2Fx.php')).status, 403);
  assert.equal(mw.check(req('9.9.9.3', CHROME, {}, '/.env')).status, 403);
  assert.equal(mw.check(req('9.9.9.4', CHROME, {}, '/php-guide')), null);
  const g = botDefector({ traps: [/\.php$/g] });
  assert.equal(g.check(req('9.9.9.5', CHROME, {}, '/a.php')).status, 403);
  assert.equal(g.check(req('9.9.9.6', CHROME, {}, '/b.php')).status, 403);
});

test('traps can be customised or turned off', () => {
  assert.equal(botDefector({ traps: ['/secret-trap/'] }).check(req('9.9.9.9', CHROME, {}, '/secret-trap')).status, 403);
  assert.equal(botDefector({ traps: [] }).check(req('9.9.9.9', CHROME, {}, '/.env')), null);
});

test('counts allowed and blocked requests by reason', () => {
  const mw = botDefector();
  mw(req('1.1.1.1'), res());
  mw(req('1.1.1.2', 'curl/8'), res());
  mw(req('1.1.1.3', 'wget/1'), res());
  mw(req('1.1.1.4', CHROME, {}, '/.env'), res());
  assert.deepEqual(mw.stats(), { allowed: 1, blocked: 3, reasons: { 'blocked agent': 2, trap: 1 } });
});

test('stats({ reset: true }) returns the counts and starts from zero', () => {
  const mw = botDefector();
  mw(req('1.1.1.1'), res());
  mw(req('1.1.1.2', 'curl/8'), res());
  assert.deepEqual(mw.stats({ reset: true }), { allowed: 1, blocked: 1, reasons: { 'blocked agent': 1 } });
  assert.deepEqual(mw.stats(), { allowed: 0, blocked: 0, reasons: {} });
  mw(req('1.1.1.3'), res());
  assert.deepEqual(mw.stats(), { allowed: 1, blocked: 0, reasons: {} });
});

test('requireBrowserHeaders blocks requests without Accept/Accept-Language', () => {
  const mw = botDefector({ requireBrowserHeaders: true });
  const browser = { accept: 'text/html', 'accept-language': 'en-US' };
  assert.equal(mw.check(req('2.2.2.2', CHROME, browser)), null);
  assert.equal(mw.check(req('2.2.2.3', CHROME)).reason, 'missing browser headers');
  const google = 'Mozilla/5.0 (compatible; Googlebot/2.1)';
  assert.equal(mw.check(req('2.2.2.4', google)), null);
  assert.equal(botDefector().check(req('2.2.2.5', CHROME)), null);
});

test('respond replaces the default block response', () => {
  const mw = botDefector({
    respond: (v, _req, r) => {
      r.statusCode = v.status;
      r.end(JSON.stringify({ error: v.reason }));
    },
  });
  const r = res();
  mw(req('3.3.3.3', 'curl/8'), r);
  assert.equal(r.statusCode, 403);
  assert.equal(r.body, '{"error":"blocked agent: curl"}');
});

test('dryRun reports blocks but lets every request through', () => {
  const seen = [];
  const mw = botDefector({ dryRun: true, onBlock: (v) => seen.push(v.reason) });
  const r = res();
  let called = false;
  mw(req('1.2.3.4', 'curl/8.5'), r, () => (called = true));
  assert.ok(called);
  assert.equal(r.statusCode, undefined);
  assert.deepEqual(seen, ['blocked agent: curl']);
  assert.equal(mw.stats().blocked, 1);
});

test('ban(ip) blocks that IP until it expires or is unbanned', () => {
  const mw = botDefector();
  mw.ban('1.2.3.4');
  assert.equal(mw.check(req('1.2.3.4')).status, 403);
  assert.equal(mw.check(req('5.6.7.8')), null);
  mw.unban('1.2.3.4');
  assert.equal(mw.check(req('1.2.3.4')), null);
  mw.ban('1.2.3.4', -1);
  assert.equal(mw.check(req('1.2.3.4')), null);
});

test('skip lets matching requests through unchecked', () => {
  const mw = botDefector({ skip: (r) => r.url === '/healthz', rateLimit: { limit: 1, windowMs: 60_000 } });
  for (let i = 0; i < 3; i++) assert.equal(mw.check(req('1.2.3.4', 'curl/8', {}, '/healthz')), null);
  assert.equal(mw.check(req('1.2.3.4', 'curl/8', {}, '/')).reason, 'blocked agent: curl');
});

test('IPv6 addresses in the same /64 share bans and the rate limit', () => {
  const mw = botDefector({ rateLimit: { limit: 2, windowMs: 60_000 } });
  assert.equal(mw.check(req('2001:db8:1:2::1')), null);
  assert.equal(mw.check(req('2001:db8:1:2::2')), null);
  assert.equal(mw.check(req('2001:db8:1:2:ffff::3')).status, 429);
  assert.equal(mw.check(req('2001:db8:1:3::1')), null);

  mw.check(req('2001:db8:9:9::1', CHROME, {}, '/.env'));
  assert.equal(mw.check(req('2001:db8:9:9::abcd')).reason, 'banned');
  assert.ok(mw.unban('2001:db8:9:9::42'));
  assert.equal(mw.check(req('2001:db8:9:9::abcd')), null);
});

test('ipv6Subnet: false counts each IPv6 address, and mapped IPv4 matches plain IPv4', () => {
  const mw = botDefector({ ipv6Subnet: false });
  mw.ban('2001:db8::1');
  assert.equal(mw.check(req('2001:db8::2')), null);
  assert.equal(mw.check(req('2001:db8::1')).reason, 'banned');
  mw.ban('1.2.3.4');
  assert.equal(mw.check(req('::ffff:1.2.3.4')).reason, 'banned');
});

test('banAfterLimited bans a client that ignores 429s', () => {
  const mw = botDefector({ rateLimit: { limit: 1, windowMs: 60_000 }, banAfterLimited: 2 });
  assert.equal(mw.check(req('7.7.7.7')), null);
  assert.equal(mw.check(req('7.7.7.7')).status, 429);
  assert.equal(mw.check(req('7.7.7.7')).reason, 'banned: kept going after 429');
  assert.equal(mw.check(req('7.7.7.7')).reason, 'banned');
  assert.equal(mw.check(req('7.7.7.8')), null);
  assert.ok(mw.unban('7.7.7.7'));
});

test('without banAfterLimited a limited client only gets 429s', () => {
  const mw = botDefector({ rateLimit: { limit: 1, windowMs: 60_000 } });
  mw.check(req('7.7.7.9'));
  for (let i = 0; i < 50; i++) assert.equal(mw.check(req('7.7.7.9')).status, 429);
});

test('bans() lists current bans so they can be restored', () => {
  const mw = botDefector();
  mw.ban('1.2.3.4', 60_000);
  mw.ban('5.6.7.8', -1);
  mw.check({ ...req('9.9.9.9'), url: '/.env' });
  const list = mw.bans();
  assert.deepEqual(list.map((b) => b.ip).sort(), ['1.2.3.4', '9.9.9.9']);
  const fresh = botDefector();
  for (const { ip, until } of list) fresh.ban(ip, until - Date.now());
  assert.equal(fresh.check(req('1.2.3.4')).reason, 'banned');
  assert.equal(fresh.check(req('9.9.9.9')).reason, 'banned');
  mw.unban('1.2.3.4');
  assert.deepEqual(mw.bans().map((b) => b.ip), ['9.9.9.9']);
});

test('rateLimit.headers sends RateLimit-* headers', () => {
  const mw = botDefector({ rateLimit: { limit: 2, windowMs: 60_000, headers: true } });
  const r1 = res();
  mw(req('8.8.4.4'), r1);
  assert.equal(r1.headers['ratelimit-limit'], 2);
  assert.equal(r1.headers['ratelimit-remaining'], 1);
  assert.equal(r1.headers['ratelimit-reset'], 60);
  mw(req('8.8.4.4'), res());
  const r3 = res();
  mw(req('8.8.4.4'), r3);
  assert.equal(r3.statusCode, 429);
  assert.equal(r3.headers['ratelimit-remaining'], 0);
});

test('no RateLimit-* headers unless asked', () => {
  const r = res();
  botDefector()(req('8.8.4.5'), r);
  assert.equal(r.headers['ratelimit-limit'], undefined);
});

test('onBan reports trap and banAfterLimited bans, not manual ones', () => {
  const bans = [];
  const mw = botDefector({ banMs: 1000, banAfterLimited: 1, rateLimit: { limit: 1, windowMs: 60_000 }, onBan: (b, r) => bans.push({ ...b, url: r.url }) });
  const before = Date.now();
  mw.check(req('7.7.7.1', CHROME, {}, '/.env?x=1'));
  mw.check(req('7.7.7.2'));
  mw.check(req('7.7.7.2'));
  mw.ban('7.7.7.3');
  assert.deepEqual(bans.map((b) => [b.ip, b.reason, b.url]), [
    ['7.7.7.1', 'trap: /.env', '/.env?x=1'],
    ['7.7.7.2', 'banned: kept going after 429', '/'],
  ]);
  assert.ok(bans[0].until >= before + 1000 && bans[0].until <= Date.now() + 1000);
  assert.deepEqual(mw.bans().map((b) => b.until).slice(0, 2), bans.map((b) => b.until));
});

test('bans send Retry-After with the time left', () => {
  const mw = botDefector({ banMs: 10 * 60_000 });
  const trap = res();
  mw(req('8.8.4.4', CHROME, {}, '/.env'), trap);
  assert.equal(trap.headers['retry-after'], 600);
  mw.ban('8.8.4.5', 90_000);
  const banned = res();
  mw(req('8.8.4.5'), banned);
  assert.equal(banned.statusCode, 403);
  assert.ok([89, 90].includes(banned.headers['retry-after']));
});

test('trustProxy forwarded reads the last for= of the Forwarded header', () => {
  const ip = (v) => clientIp(req('127.0.0.1', CHROME, { forwarded: v }), 'forwarded');
  assert.equal(ip('for=6.6.6.6, for=198.51.100.7;proto=https;by=10.0.0.1'), '198.51.100.7');
  assert.equal(ip('proto=https; For="[2001:db8::1]:4711"'), '2001:db8::1');
  assert.equal(ip('for=198.51.100.7:8080'), '198.51.100.7');
  assert.equal(ip('proto=https'), '127.0.0.1');
  assert.equal(clientIp(req('127.0.0.1'), 'forwarded'), '127.0.0.1');
  const mw = botDefector({ trustProxy: 'forwarded', blockIps: ['198.51.100.7'] });
  assert.equal(mw.check(req('127.0.0.1', CHROME, { forwarded: 'for=198.51.100.7' })).reason, 'blocked IP');
});

test("trustProxy 'x-forwarded-for' reads the list from the right", () => {
  const r = { socket: { remoteAddress: '127.0.0.1' }, headers: { 'x-forwarded-for': '6.6.6.6, 10.0.0.1' } };
  assert.equal(clientIp(r, 'X-Forwarded-For'), '10.0.0.1');
});

test('trustProxy as a list of proxy ranges skips trusted hops from the right', () => {
  const trust = ['10.0.0.0/8', '173.245.48.0/20'];
  const xff = (v) => ({ 'x-forwarded-for': v });
  // Via Cloudflare, then the local load balancer: the client is the first untrusted entry.
  assert.equal(clientIp(req('10.0.0.2', CHROME, xff('6.6.6.6, 198.51.100.7, 173.245.48.5')), trust), '198.51.100.7');
  // A direct connection from outside the list can't pick its IP with the header.
  assert.equal(clientIp(req('198.51.100.9', CHROME, xff('10.0.0.1')), trust), '198.51.100.9');
  // Only trusted hops: the leftmost one is all we know.
  assert.equal(clientIp(req('10.0.0.2', CHROME, xff('10.0.0.3')), trust), '10.0.0.3');
  assert.equal(clientIp(req('10.0.0.2', CHROME), trust), '10.0.0.2');
  const mw = botDefector({ trustProxy: trust, blockIps: ['198.51.100.7'] });
  assert.equal(mw.check(req('10.0.0.2', CHROME, xff('198.51.100.7')))?.reason, 'blocked IP');
});

test('a proxy header value that is not an IP falls back to the socket address', () => {
  const ip = (headers, trust) => clientIp(req('127.0.0.1', CHROME, headers), trust);
  assert.equal(ip({ forwarded: 'for=unknown' }, 'forwarded'), '127.0.0.1');
  assert.equal(ip({ forwarded: 'for=_hidden;proto=https' }, 'forwarded'), '127.0.0.1');
  assert.equal(ip({ 'x-real-ip': 'not-an-ip' }, 'x-real-ip'), '127.0.0.1');
  assert.equal(ip({ 'x-real-ip': '[2001:db8::1]:443' }, 'x-real-ip'), '2001:db8::1');
  // Junk values must not each count as a new client and dodge the rate limit.
  const mw = botDefector({ trustProxy: 'x-real-ip', rateLimit: { limit: 1, windowMs: 60_000 } });
  assert.equal(mw.check(req('127.0.0.1', CHROME, { 'x-real-ip': 'a' })), null);
  assert.equal(mw.check(req('127.0.0.1', CHROME, { 'x-real-ip': 'b' })).status, 429);
});

test('setIpLists swaps the allow and block lists at runtime', () => {
  const mw = botDefector({ blockIps: ['203.0.113.0/24'], rateLimit: false });
  assert.equal(mw.check(req('203.0.113.9'))?.reason, 'blocked IP');
  mw.setIpLists({ blockIps: ['198.51.100.7'] });
  assert.equal(mw.check(req('203.0.113.9')), null);
  assert.equal(mw.check(req('198.51.100.7'))?.reason, 'blocked IP');
  // A list left out is kept.
  mw.setIpLists({ allowIps: ['198.51.100.0/24'] });
  assert.equal(mw.check(req('198.51.100.7')), null);
  assert.equal(mw.check(req('1.2.3.4', 'curl/8.5'))?.status, 403);
});

test('setIpLists keeps the old lists when a new one is invalid', () => {
  const mw = botDefector({ blockIps: ['203.0.113.0/24'], allowIps: ['10.0.0.1'], rateLimit: false });
  assert.throws(() => mw.setIpLists({ allowIps: ['10.0.0.2'], blockIps: ['not-an-ip'] }), /Invalid IP/);
  assert.equal(mw.check(req('203.0.113.9'))?.reason, 'blocked IP');
  assert.equal(mw.check(req('10.0.0.2', 'curl/8.5'))?.status, 403);
  assert.equal(mw.check(req('10.0.0.1', 'curl/8.5')), null);
});

test('bans() says why each client was banned', () => {
  const mw = botDefector({ banAfterLimited: 1, rateLimit: { limit: 1, windowMs: 60_000 } });
  mw.ban('1.2.3.4', 60_000, 'too many failed logins');
  mw.ban('1.2.3.5', 60_000);
  mw.check({ ...req('9.9.9.9'), url: '/.env?x=1' });
  mw.check(req('9.9.9.8'));
  mw.check(req('9.9.9.8'));
  const reasons = Object.fromEntries(mw.bans().map((b) => [b.ip, b.reason]));
  assert.deepEqual(reasons, {
    '1.2.3.4': 'too many failed logins',
    '1.2.3.5': 'manual',
    '9.9.9.9': 'trap: /.env',
    '9.9.9.8': 'banned: kept going after 429',
  });
  // The verdict a banned client gets stays the same.
  assert.equal(mw.check(req('1.2.3.4')).reason, 'banned');
});

test('pathLimits limits a path on its own, under its prefix and by method', () => {
  const mw = botDefector({ rateLimit: false, pathLimits: [{ path: '/login', limit: 2, windowMs: 60_000, methods: ['post'] }] });
  const post = (ip, url) => ({ ...req(ip, CHROME, {}, url), method: 'POST' });
  assert.equal(mw.check(post('1.1.1.1', '/login')), null);
  assert.equal(mw.check(post('1.1.1.1', '/login/otp?x=1')), null);
  const v = mw.check(post('1.1.1.1', '/LOGIN'));
  assert.equal(v.status, 429);
  assert.equal(v.reason, 'rate limited: /login');
  assert.ok(v.retryAfterMs > 0);
  // Other methods, other paths and other clients are not counted.
  assert.equal(mw.check({ ...req('1.1.1.1', CHROME, {}, '/login'), method: 'GET' }), null);
  assert.equal(mw.check(post('1.1.1.1', '/loginx')), null);
  assert.equal(mw.check(post('1.1.1.2', '/login')), null);
});

test('pathLimits takes a RegExp and counts towards banAfterLimited', () => {
  const mw = botDefector({ rateLimit: { limit: 100, windowMs: 60_000 }, banAfterLimited: 2, pathLimits: [{ path: /^\/api\/search/, limit: 1, windowMs: 60_000 }] });
  const r = (url) => mw.check(req('3.3.3.3', CHROME, {}, url));
  assert.equal(r('/api/search?q=a'), null);
  assert.equal(r('/api/search?q=b').status, 429);
  assert.equal(r('/'), null);
  assert.equal(r('/api/search?q=c').reason, 'banned: kept going after 429');
  assert.equal(r('/').reason, 'banned');
});

test('banGrowth makes repeat automatic bans longer, up to maxBanMs', () => {
  const lengths = [];
  const mw = botDefector({ banMs: 1000, banGrowth: 3, maxBanMs: 5000, onBan: (b) => lengths.push(b.until) });
  for (let i = 0; i < 3; i++) {
    const t = Date.now();
    const v = mw.check(req('6.6.6.6', CHROME, {}, '/.env'));
    lengths[i] -= t;
    assert.equal(v.retryAfterMs, [1000, 3000, 5000][i]);
    mw.unban('6.6.6.6');
  }
  assert.ok(Math.abs(lengths[1] - 3000) < 50 && Math.abs(lengths[2] - 5000) < 50);
  assert.equal(mw.check(req('6.6.6.7', CHROME, {}, '/.env')).retryAfterMs, 1000);
});

test('unban(ip, { forget: true }) restarts banGrowth from banMs', () => {
  const mw = botDefector({ banMs: 1000, banGrowth: 3 });
  assert.equal(mw.check(req('6.6.7.1', CHROME, {}, '/.env')).retryAfterMs, 1000);
  assert.ok(mw.unban('6.6.7.1', { forget: true }));
  assert.equal(mw.check(req('6.6.7.1', CHROME, {}, '/.env')).retryAfterMs, 1000);
  mw.unban('6.6.7.1');
  assert.equal(mw.check(req('6.6.7.1', CHROME, {}, '/.env')).retryAfterMs, 3000);
  assert.equal(mw.unban('6.6.7.2', { forget: true }), false);
});

test('without banGrowth every automatic ban lasts banMs', () => {
  const mw = botDefector({ banMs: 1000 });
  for (let i = 0; i < 3; i++) {
    assert.equal(mw.check(req('6.6.6.8', CHROME, {}, '/.env')).retryAfterMs, 1000);
    mw.unban('6.6.6.8');
  }
});

test('ban(ip, Infinity) lasts until unban and sends no Retry-After', () => {
  const mw = botDefector();
  mw.ban('198.51.100.30', Infinity, 'abuse');
  const r = res();
  mw(req('198.51.100.30'), r);
  assert.equal(r.statusCode, 403);
  assert.equal(r.headers['retry-after'], undefined);
  assert.deepEqual(mw.bans(), [{ ip: '198.51.100.30', reason: 'abuse', until: Infinity }]);
  mw.unban('198.51.100.30');
  assert.equal(mw.check(req('198.51.100.30')), null);
});

test('restoreBans() puts back bans saved as JSON, permanent ones included', () => {
  const mw = botDefector({ rateLimit: false });
  mw.ban('1.2.3.4', 60_000, 'scraper');
  mw.ban('5.6.7.8', Infinity);
  const saved = JSON.parse(JSON.stringify(mw.bans()));
  const fresh = botDefector({ rateLimit: false });
  const n = fresh.restoreBans([...saved, { ip: '9.9.9.9', until: Date.now() - 1 }, null]);
  assert.equal(n, 2);
  assert.equal(fresh.check(req('1.2.3.4')).reason, 'banned');
  assert.equal(fresh.check(req('5.6.7.8')).retryAfterMs, Infinity);
  assert.equal(fresh.check(req('9.9.9.9')), null);
  assert.deepEqual(fresh.bans().map((b) => [b.ip, b.reason]), [['1.2.3.4', 'scraper'], ['5.6.7.8', 'manual']]);
});
