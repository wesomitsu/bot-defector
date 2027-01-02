import { ipMatcher, parseIp } from './ip.js';
import { createRateLimiter } from './rate-limit.js';
import { checkUserAgent } from './user-agent.js';
import { BOT_DOMAINS, claimedBot, verifyBot } from './verify-bot.js';

export { checkUserAgent, BAD_AGENTS, GOOD_AGENTS } from './user-agent.js';
export { ipMatcher, parseIp } from './ip.js';
export { createRateLimiter } from './rate-limit.js';
export { loadIpList, parseIpList } from './list.js';
export { BOT_DOMAINS, claimedBot, verifyBot } from './verify-bot.js';

// The client IP. Only reads X-Forwarded-For when trustProxy is on, because
// anyone can send that header when there's no proxy in front of you.
// trustProxy is the number of proxies in front of you (true = 1). Each proxy
// appends the address it saw, so the client is that many entries from the
// right; anything further left was sent by the client and can be faked.
// Some proxies (Azure App Service, some IIS setups) add the port as well:
// "203.0.113.7:51234" or "[2001:db8::1]:443". Without stripping it, every new
// connection would look like a new client.
const proxyMatchers = new WeakMap();

function stripPort(entry) {
  const v6 = entry.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (v6) return v6[1];
  const v4 = entry.match(/^(\d+\.\d+\.\d+\.\d+):\d+$/);
  return v4 ? v4[1] : entry;
}

// A header name (e.g. 'cf-connecting-ip', 'x-real-ip') reads the client IP
// from that header, which proxies like Cloudflare and Nginx set to one address.
// 'forwarded' reads the for= of the last element of the standard Forwarded header.
// A list of IPs or CIDR ranges (e.g. Cloudflare's) trusts X-Forwarded-For only on
// connections from those addresses, and skips them from the right to find the client.
export function clientIp(req, trustProxy = false) {
  if (Array.isArray(trustProxy)) {
    let trusted = proxyMatchers.get(trustProxy);
    if (!trusted) proxyMatchers.set(trustProxy, (trusted = ipMatcher(trustProxy)));
    let ip = req.socket?.remoteAddress ?? '';
    const list = String(req.headers?.['x-forwarded-for'] ?? '').split(',').map((s) => stripPort(s.trim())).filter(Boolean);
    while (trusted(ip) && list.length) ip = list.pop();
    return ip;
  }
  // 'x-forwarded-for' holds a list the client can prepend to, so read it like trustProxy: true.
  if (typeof trustProxy === 'string' && trustProxy.toLowerCase() === 'x-forwarded-for') trustProxy = 1;
  if (typeof trustProxy === 'string') {
    const name = trustProxy.toLowerCase();
    let value = String(req.headers?.[name] ?? '').trim();
    // The standard Forwarded header (RFC 7239): 'for=192.0.2.60;proto=https, for="[2001:db8::1]:4711"'.
    // The last proxy appends the last element, so read its for= value.
    if (name === 'forwarded') value = value.split(',').pop().match(/(?:^|;)\s*for=\s*"?([^";,]*)"?/i)?.[1]?.trim() ?? '';
    // A value that isn't an address (RFC 7239 allows for=unknown and obfuscated
    // ids like for=_hidden, and a misconfigured proxy can pass junk through)
    // falls back to the socket, so it can't become a shared or made-up client.
    value = stripPort(value);
    if (value && parseIp(value)) return value;
    return req.socket?.remoteAddress ?? '';
  }
  const hops = trustProxy === true ? 1 : Number(trustProxy) || 0;
  if (hops > 0) {
    const list = String(req.headers?.['x-forwarded-for'] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
    if (list.length) return stripPort(list[Math.max(0, list.length - hops)]);
  }
  return req.socket?.remoteAddress ?? '';
}

export function botDefector(options = {}) {
  const {
    allowIps = [],
    blockIps = [],
    trustProxy = false,
    userAgents = true,
    rateLimit = { limit: 120, windowMs: 60_000 },
    // Real browsers always send Accept and Accept-Language on page loads. Off by
    // default because API clients and some monitors don't.
    requireBrowserHeaders = false,
    onBlock = () => {},
    // Custom block response: (verdict, req, res) => void. Must end the response.
    respond = null,
    // Paths no real visitor asks for. Hitting one bans that IP for banMs.
    traps = ['/wp-login.php', '/wp-admin', '/xmlrpc.php', '/.env', '/.git/config', '/phpmyadmin'],
    banMs = 60 * 60_000,
    // Report-only: count and call onBlock, but let every request through.
    dryRun = false,
    // (req) => true lets a request through without any check, e.g. a health check.
    skip = null,
    // IPv6 clients usually get a whole /64, so one person can rotate through
    // billions of addresses. Bans and the rate limit count the subnet as one
    // client. false counts every IPv6 address on its own.
    ipv6Subnet = 64,
    // Ban a client that keeps going after this many 429s in one rate-limit
    // window, for banMs. 0 turns it off.
    banAfterLimited = 0,
    // (ban, req) => void when a trap or banAfterLimited bans a client; ban is { ip, until, reason }.
    onBan = () => {},
    // Tighter limits for some paths, e.g. [{ path: '/login', limit: 5, windowMs: 60_000, methods: ['POST'] }].
    // Each is counted on its own, on top of rateLimit.
    pathLimits = [],
    // Each automatic ban for a client banned before lasts this many times longer
    // than its last one (2: 1h, 2h, 4h...), up to maxBanMs. 1 keeps every ban at banMs.
    // A client is forgotten once as long as its last ban has passed since it ended.
    banGrowth = 1,
    maxBanMs = 7 * 24 * 60 * 60_000,
    // Confirm that a client claiming to be Googlebot, Bingbot... comes from that
    // search engine (reverse + forward DNS) and block it otherwise. true, or
    // { domains, reverse, lookup, cacheMs } to change the bots or the resolver.
    verifyBots = false,
  } = options;
  const verifyOpts = verifyBots === true ? {} : verifyBots || null;
  const botDomains = verifyOpts?.domains ?? BOT_DOMAINS;
  const verifyCacheMs = verifyOpts?.cacheMs ?? 24 * 60 * 60_000;
  // `${bot} ${ip}` -> { ok, at } for finished lookups, or a Promise while one runs.
  const verified = new Map();
  const verifyKey = (req, ip) => {
    const bot = claimedBot(req.headers?.['user-agent'], botDomains);
    return bot ? { bot, key: `${bot} ${ip}` } : null;
  };
  // Starts (or reuses) the lookup for a request that claims to be a known bot.
  // Returns a Promise to wait for, or null when there's nothing to wait for.
  const pendingVerify = (req) => {
    if (!verifyOpts) return null;
    const ip = clientIp(req, trustProxy);
    const claim = verifyKey(req, ip);
    if (!claim) return null;
    const cached = verified.get(claim.key);
    if (cached instanceof Promise) return cached;
    if (cached && Date.now() - cached.at < verifyCacheMs) return null;
    const p = verifyBot(ip, claim.bot, { ...verifyOpts, domains: botDomains }).then((ok) => {
      verified.set(claim.key, { ok, at: Date.now() });
    });
    verified.set(claim.key, p);
    return p;
  };

  // The key bans and the rate limit use for an IP.
  function clientKey(ip) {
    const parsed = parseIp(ip);
    if (!parsed) return ip;
    if (parsed.bits === 32 || !ipv6Subnet) return `${parsed.bits}:${parsed.value}`;
    const shift = BigInt(128 - ipv6Subnet);
    return `128:${(parsed.value >> shift) << shift}/${ipv6Subnet}`;
  }

  let allowed = ipMatcher(allowIps);
  let blocked = ipMatcher(blockIps);
  const banned = new Map();
  // The IP and reason each ban was made for, so bans() can hand back something ban() takes.
  const banIps = new Map();
  const setBan = (ip, key, until, reason) => {
    banned.set(key, until);
    banIps.set(key, { ip, reason });
  };
  // key -> { ms, forgetAt }: the length of a client's last automatic ban, for banGrowth.
  const offences = new Map();
  // Bans the client and returns how long the ban lasts.
  const autoBan = (ip, key, reason, req) => {
    const t = Date.now();
    let ms = banMs;
    if (banGrowth > 1) {
      const last = offences.get(key);
      if (last && last.forgetAt > t) ms = Math.max(banMs, Math.min(maxBanMs, last.ms * banGrowth));
      offences.set(key, { ms, forgetAt: t + 2 * ms });
    }
    const until = t + ms;
    setBan(ip, key, until, reason);
    onBan({ ip, until, reason }, req);
    return ms;
  };
  const strikes = new Map();
  // Scanners also ask for /%2Eenv or //wp-login.php, which most servers
  // treat like the plain path, so decode and collapse slashes before matching.
  // A request line can also hold a full URL (GET http://site/.env), which Node
  // passes on as req.url and Express routes by its path, so drop the scheme and host.
  const norm = (p) => {
    let path = String(p).replace(/^[a-z][a-z\d+.-]*:\/\/[^/?#]*/i, '').split('?')[0];
    try { path = decodeURIComponent(path); } catch {}
    // Static file servers resolve /assets/../.env and /./.env to /.env, so do the same.
    const out = [];
    for (const seg of path.toLowerCase().split('/')) {
      if (seg === '..') out.pop();
      else if (seg && seg !== '.') out.push(seg);
    }
    return out.length ? `/${out.join('/')}` : '';
  };
  const trapSet = new Set(traps.filter((t) => typeof t === 'string').map(norm));
  // A RegExp trap is tested against the normalised path, e.g. /\.php$/ on a site without PHP.
  const trapRes = traps.filter((t) => t instanceof RegExp);
  // A trap also covers everything under it: /wp-admin catches /wp-admin/setup-config.php.
  const isTrap = (url) => {
    const path = norm(url);
    if (trapRes.some((re) => { re.lastIndex = 0; return re.test(path); })) return true;
    for (let i = path.indexOf('/', 1); i > 0; i = path.indexOf('/', i + 1)) if (trapSet.has(path.slice(0, i))) return true;
    return trapSet.has(path);
  };
  const limiter = rateLimit ? createRateLimiter(rateLimit) : null;
  // A string path covers itself and everything under it (/login, /login/otp), like a trap.
  const routes = pathLimits.map((r) => {
    const methods = r.methods?.map((m) => String(m).toUpperCase());
    const prefix = typeof r.path === 'string' ? norm(r.path) : null;
    const matches = (path, method) => {
      if (methods && !methods.includes(String(method ?? 'GET').toUpperCase())) return false;
      if (r.path instanceof RegExp) { r.path.lastIndex = 0; return r.path.test(path); }
      return path === prefix || path.startsWith(`${prefix}/`);
    };
    return { label: String(r.path), matches, limiter: createRateLimiter({ limit: r.limit, windowMs: r.windowMs }) };
  });
  // rateLimit.headers: tell clients their budget with RateLimit-* headers.
  const hitFor = new WeakMap();
  setInterval(() => {
    limiter?.sweep();
    for (const r of routes) r.limiter.sweep();
    strikes.clear();
    const t = Date.now();
    for (const [key, until] of banned) if (until <= t) { banned.delete(key); banIps.delete(key); }
    for (const [key, o] of offences) if (o.forgetAt <= t) offences.delete(key);
    for (const [key, v] of verified) if (!(v instanceof Promise) && t - v.at >= verifyCacheMs) verified.delete(key);
  }, rateLimit?.windowMs ?? 60_000).unref();

  // Returns null to let the request through, or { ip, status, reason, retryAfterMs }.
  function check(req) {
    if (skip?.(req)) return null;
    const ip = clientIp(req, trustProxy);
    const key = clientKey(ip);
    if (allowed(ip)) return null;
    if (blocked(ip)) return { ip, status: 403, reason: 'blocked IP' };
    const until = banned.get(key) ?? 0;
    if (until > Date.now()) return { ip, status: 403, reason: 'banned', retryAfterMs: until - Date.now() };
    if (isTrap(req.url ?? '')) {
      const reason = `trap: ${String(req.url).split('?')[0]}`;
      return { ip, status: 403, reason, retryAfterMs: autoBan(ip, key, reason, req) };
    }
    // A known bot's name from an address that isn't the bot's. Until a lookup
    // has finished (check() called on its own), the request is let through.
    if (verifyOpts) {
      const claim = verifyKey(req, ip);
      const v = claim && verified.get(claim.key);
      if (v && !(v instanceof Promise) && !v.ok) return { ip, status: 403, reason: `fake bot: ${claim.bot}` };
    }
    if (userAgents) {
      const ua = checkUserAgent(req.headers?.['user-agent'], userAgents === true ? {} : userAgents);
      if (ua.bot) return { ip, status: 403, reason: ua.reason };
    }
    if (requireBrowserHeaders && !(req.headers?.accept && req.headers?.['accept-language'])) {
      const ua = checkUserAgent(req.headers?.['user-agent']);
      if (!ua.reason?.startsWith('allowed agent')) return { ip, status: 403, reason: 'missing browser headers' };
    }
    // A 429 counts towards banAfterLimited, whichever limit it came from.
    const limited = (retryAfterMs, reason) => {
      const n = (strikes.get(key) ?? 0) + 1;
      strikes.set(key, n);
      if (banAfterLimited && n >= banAfterLimited) {
        strikes.delete(key);
        const ms = autoBan(ip, key, 'banned: kept going after 429', req);
        return { ip, status: 403, reason: 'banned: kept going after 429', retryAfterMs: ms };
      }
      return { ip, status: 429, reason, retryAfterMs };
    };
    if (limiter) {
      const r = limiter.hit(key);
      if (rateLimit.headers) hitFor.set(req, r);
      if (r.limited) return limited(r.retryAfterMs, 'rate limited');
    }
    if (routes.length) {
      const path = norm(req.url ?? '');
      for (const route of routes) {
        if (!route.matches(path, req.method)) continue;
        const r = route.limiter.hit(key);
        if (r.limited) return limited(r.retryAfterMs, `rate limited: ${route.label}`);
      }
    }
    return null;
  }

  // Works with Express, Connect, and plain node:http (call it with (req, res, next)).
  let stats = { allowed: 0, blocked: 0, reasons: {} };

  function middleware(req, res, next = () => {}) {
    // Requests claiming to be a search engine wait for its DNS check first.
    if (!skip?.(req)) {
      const wait = pendingVerify(req);
      if (wait) return void wait.then(() => run(req, res, next));
    }
    run(req, res, next);
  }

  function run(req, res, next) {
    const verdict = check(req);
    const hit = hitFor.get(req);
    if (hit && !dryRun) {
      const limit = rateLimit.limit ?? 60;
      res.setHeader('RateLimit-Limit', limit);
      res.setHeader('RateLimit-Remaining', Math.max(0, limit - hit.count));
      res.setHeader('RateLimit-Reset', Math.ceil(hit.resetMs / 1000));
    }
    if (!verdict) {
      stats.allowed++;
      return next();
    }
    stats.blocked++;
    // Group "blocked agent: curl" and "trap: /.env" style reasons by their kind.
    const kind = verdict.reason.split(':')[0];
    stats.reasons[kind] = (stats.reasons[kind] ?? 0) + 1;
    onBlock(verdict, req);
    if (dryRun) return next();
    // A permanent ban (ban(ip, Infinity)) has no time to come back at.
    if (verdict.retryAfterMs && Number.isFinite(verdict.retryAfterMs)) res.setHeader('Retry-After', Math.ceil(verdict.retryAfterMs / 1000));
    if (respond) return respond(verdict, req, res);
    res.statusCode = verdict.status;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.end(verdict.status === 429 ? 'Too many requests\n' : 'Forbidden\n');
  }

  middleware.check = check;
  // stats({ reset: true }) hands back the counts and starts again from zero,
  // e.g. to log or export how many requests were blocked each minute.
  middleware.stats = ({ reset = false } = {}) => {
    const out = structuredClone(stats);
    if (reset) stats = { allowed: 0, blocked: 0, reasons: {} };
    return out;
  };
  middleware.ban = (ip, ms = banMs, reason = 'manual') => void setBan(ip, clientKey(ip), Date.now() + ms, String(reason));
  // Swaps in new allow/block lists, e.g. after a blocklist file changed. A list
  // left out stays as it is. Entries are checked first, so a bad list changes nothing.
  middleware.setIpLists = (lists = {}) => {
    const nextAllowed = lists.allowIps ? ipMatcher(lists.allowIps) : allowed;
    const nextBlocked = lists.blockIps ? ipMatcher(lists.blockIps) : blocked;
    allowed = nextAllowed;
    blocked = nextBlocked;
  };
  // unban(ip, { forget: true }) also drops the client's earlier bans, so with
  // banGrowth a ban made by mistake doesn't make its next one longer.
  middleware.unban = (ip, { forget = false } = {}) => {
    const key = clientKey(ip);
    const forgot = forget && offences.delete(key);
    return (banIps.delete(key) && banned.delete(key)) || forgot;
  };
  // Puts back a list from bans(), e.g. read from a file on startup. JSON turns a
  // permanent ban's until (Infinity) into null, so null counts as permanent too.
  // Bans that already ended are skipped. Returns how many were restored.
  middleware.restoreBans = (list = []) => {
    const t = Date.now();
    let n = 0;
    for (const b of list) {
      if (!b?.ip) continue;
      const until = b.until == null ? Infinity : Number(b.until);
      if (!(until > t)) continue;
      setBan(b.ip, clientKey(b.ip), until, String(b.reason ?? 'manual'));
      n++;
    }
    return n;
  };
  // Current bans as [{ ip, until, reason }] (until in ms since epoch), e.g. to save on shutdown.
  middleware.bans = () => {
    const t = Date.now();
    return [...banned].filter(([, until]) => until > t).map(([key, until]) => ({ ...banIps.get(key), until }));
  };
  return middleware;
}
