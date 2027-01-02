# bot-defector

Simple bot detection and IP blocking for Node.js websites. One middleware,
no dependencies, nothing to sign up for and no API keys.

It blocks:
- **Bot user agents**: `curl`, `python-requests`, headless browsers, SEO scrapers, AI crawlers (GPTBot, ClaudeBot, PerplexityBot, AI2Bot, img2dataset, Meta's and Amazon's...) and similar, while letting search engines and link previews through
- **Blocked IPs and ranges**: single IPs or CIDR ranges, IPv4 and IPv6 (including IPv4-mapped ranges like `::ffff:203.0.113.0/120`)
- **Trap paths**: an IP that asks for `/wp-login.php`, `/.env` and the like is banned for an hour (also anything under a trap, like `/wp-admin/setup-config.php`, and also caught when percent-encoded, like `/%2Eenv`, or with doubled slashes or `..` segments like `/assets/../.env`, or as a full URL like `GET http://site/.env`)
- **Too many requests**: 120 per minute per IP by default, answered with `429` and `Retry-After`

## Install

```sh
npm install github:wesomitsu/bot-defector
```

## Express

```js
import express from 'express';
import { botDefector } from 'bot-defector';

const app = express();
app.use(botDefector());
```

## Plain Node

```js
import { createServer } from 'node:http';
import { botDefector } from 'bot-defector';

const defend = botDefector();
createServer((req, res) => defend(req, res, () => res.end('Hello'))).listen(3000);
```

See [`examples/server.js`](examples/server.js) for a runnable version.

## Options

```js
botDefector({
  allowIps: ['10.0.0.0/8'],          // never blocked (your office, monitoring)
  blockIps: ['203.0.113.0/24'],      // always blocked
  trustProxy: false,                 // true (or the number of proxies, a header like 'cf-connecting-ip', or the proxies' IP ranges) behind Nginx, Cloudflare, a load balancer...
  userAgents: true,                  // false to skip, or { block: [...], allow: [...] } to use your own lists
  verifyBots: false,                 // true: block a "Googlebot" or "bingbot" that isn't from Google or Bing (DNS check)
  rateLimit: { limit: 120, windowMs: 60_000 }, // false to turn off
  requireBrowserHeaders: false,      // true: block requests without Accept + Accept-Language (not for APIs)
  traps: ['/wp-login.php', '/.env'], // [] to turn off; a RegExp like /\.php$/ matches the path
  banMs: 60 * 60_000,                // how long a ban lasts
  banGrowth: 1,                      // e.g. 2: a client banned again gets 2h, then 4h... (up to maxBanMs, 7 days)
  banAfterLimited: 0,                // e.g. 20: ban a client that gets 20 429s in one window and keeps going
  ipv6Subnet: 64,                    // IPv6 addresses in the same /64 count as one client; false to count each
  pathLimits: [],                    // e.g. [{ path: '/login', limit: 5, windowMs: 60_000, methods: ['POST'] }]
  dryRun: false,                     // true: only report (onBlock, stats), never block
  skip: (req) => req.url === '/healthz', // let some requests through unchecked
  onBlock: (verdict, req) => console.log(verdict), // { ip, status, reason, retryAfterMs? }
  onBan: (ban, req) => console.log(ban), // { ip, until, reason }, when a trap or banAfterLimited bans someone
  respond: (verdict, req, res) => res.status(verdict.status).json({ error: 'blocked' }), // optional custom page/JSON
});
```

The returned middleware also has:
- `check(req)`: returns `null` or the verdict, without sending a response
- `ban(ip, ms = banMs, reason = 'manual')`: bans an IP yourself, e.g. after too many failed logins; `ms = Infinity` bans it until `unban()` or a restart (its `403` then has no `Retry-After`)
- `unban(ip)`: lifts a ban; `unban(ip, { forget: true })` also forgets the client's earlier bans, so with `banGrowth` a mistaken ban doesn't make its next one longer
- `setIpLists({ allowIps, blockIps })`: replaces either list while the server runs (a list left out is kept)
- `bans()`: current bans as `[{ ip, until, reason }]` (`until` in ms since epoch; `reason` like `trap: /.env`), e.g. for an admin page
- `restoreBans(list)`: puts back a list saved from `bans()` (e.g. as JSON on shutdown) and returns how many it restored; bans that already ended are skipped, and a permanent ban, whose `until` JSON turns into `null`, stays permanent
- `stats()`: counts so far, like `{ allowed: 120, blocked: 7, reasons: { 'blocked agent': 5, trap: 2 } }`; `stats({ reset: true })` returns them and starts counting again from zero, e.g. to log blocks per minute

With `rateLimit: { limit: 120, windowMs: 60_000, headers: true }`, each checked
response carries `RateLimit-Limit`, `RateLimit-Remaining` and `RateLimit-Reset`
(seconds until the oldest request leaves the window), so well-behaved clients
and API users can pace themselves instead of running into `429`.

A scraper that ignores `429` keeps costing you a little on every request.
With `banAfterLimited: 20`, a client that gets 20 `429`s in one rate-limit
window is banned for `banMs` (`403`, reason `banned`), like a trap hit.
A banned client's `403` carries `Retry-After` with the seconds left on the ban,
so a real user or API client that tripped it knows when to come back.

A login form or a costly search page can take a tighter limit than the rest of
the site. Each entry in `pathLimits` is counted per client on its own, on top of
`rateLimit`; a string `path` covers that path and everything under it (`/login`
also covers `/login/otp`), and a RegExp is tested against the decoded, lowercased
path. `methods` (optional) limits it to those methods, so page views of `/login`
don't use up the budget for login attempts:

```js
botDefector({
  pathLimits: [
    { path: '/login', limit: 5, windowMs: 60_000, methods: ['POST'] },
    { path: /^\/api\/search/, limit: 20, windowMs: 60_000 },
  ],
});
```

Going over one answers `429` with reason `rate limited: /login`, and counts
towards `banAfterLimited` like the site-wide limit.

Uptime monitors often use `curl` and would be blocked as bots; `skip` lets their health check through without touching the other checks.

On a site that doesn't run PHP, any `.php` request is a scanner. A RegExp in
`traps` is tested against the decoded, lowercased path without the query string,
so `traps: [/\.php$/, '/.env']` bans for `/old/setup.PHP?x=1` too.

## Fake search engine bots

Search engines are let through by their user agent, and anyone can send
`Googlebot` in theirs. With `verifyBots: true`, a request that claims to be
Googlebot, Bingbot, Applebot, YandexBot, Baiduspider or Yahoo's Slurp is checked the way the
search engines recommend: the IP's reverse DNS name must end in the engine's
domain (like `.googlebot.com`) and that name must resolve back to the same IP.
If it doesn't, the request gets `403` with reason `fake bot: googlebot`.

The first request from each IP waits for the lookup; the result is cached for a
day (`verifyBots: { cacheMs }` to change). The reverse DNS name is served by
whoever owns the IP, so a fake bot could make the lookup hang and hold its
requests open; a check that takes longer than 5 seconds counts as not verified
(`verifyBots: { timeoutMs }` to change). `check(req)` on its own doesn't wait,
so it only reports a fake once the middleware has looked that IP up.
`verifyBots: { domains: { ...BOT_DOMAINS, mybot: ['.example.com'] } }` adds your own.

## Trying it out safely

Start with `dryRun: true` to see what would be blocked before blocking anything.
Every request goes through, while `onBlock` and `stats()` report as usual:

```js
app.use(botDefector({ dryRun: true, onBlock: (v) => console.log('would block', v) }));
```

## Lists in a file

Keep long lists in a text file, one IP or range per line, with `#` comments:

```text
# blocklist.txt
203.0.113.0/24   # scraper network
198.51.100.7
```

```js
import { botDefector, loadIpList } from 'bot-defector';

app.use(botDefector({ blockIps: loadIpList('./blocklist.txt') }));
```

To pick up changes to the file without a restart, load it again and hand it
to `setIpLists`. An invalid line throws and the old list stays in use:

```js
const defender = botDefector({ blockIps: loadIpList('./blocklist.txt') });
app.use(defender);
process.on('SIGHUP', () => {
  try {
    defender.setIpLists({ blockIps: loadIpList('./blocklist.txt') });
  } catch (err) {
    console.error(`blocklist not reloaded: ${err.message}`);
  }
});
```

Large lists are fine: entries are grouped by prefix length, so checking an IP
against a 20,000-line blocklist takes about as long as against a short one.

## Behind a proxy

If your site runs behind Nginx, Cloudflare or a load balancer, every request
looks like it comes from the proxy. Set `trustProxy: true` so the client IP is
read from `X-Forwarded-For`. Only do this behind a proxy you control, because
anyone can send that header otherwise.

Each proxy adds the address it saw to the end of `X-Forwarded-For`, and a client
can put anything before that. So the IP is read from the right: with `true` the
last entry, and with two proxies in a row (Cloudflare, then Nginx) set
`trustProxy: 2` to read the second from the right. Entries further left are
never used, so a faked header can't dodge the rate limit or claim an allowed IP.
A port some proxies add (`203.0.113.7:51234`, `[2001:db8::1]:443`) is dropped.

Some proxies put the client IP in a header of their own instead: Cloudflare sets
`CF-Connecting-IP`, and Nginx is often set up to send `X-Real-IP`. Pass that
header's name, like `trustProxy: 'cf-connecting-ip'`, to read the IP from it.
Requests without the header, or with a value that isn't an IP address (like
the `for=unknown` or `for=_hidden` that `Forwarded` allows), fall back to the socket address.
`trustProxy: 'x-forwarded-for'` is read like `trustProxy: true`, from the right.
`trustProxy: 'forwarded'` reads the standard `Forwarded` header (RFC 7239), taking
the `for=` of its last element, as set by the proxy in front of you. As with
`X-Forwarded-For`, only do this when every request comes through that proxy.

If the site can also be reached directly, list your proxies' addresses instead,
like `trustProxy: ['10.0.0.0/8', '173.245.48.0/20']` (your load balancer and
Cloudflare's ranges). `X-Forwarded-For` is then only read on connections from
those addresses, and entries from the right are skipped while they are one of
your proxies, so the client is the first address that isn't. A request sent
straight to the server is judged by its socket address, whatever header it sends.

## IPv6

An IPv6 user usually gets a whole `/64` from their provider, so a bot can pick a
new address for every request and never hit the rate limit or a ban. By default
bans and the rate limit treat every address in the same `/64` as one client: a
trap hit from `2001:db8:1:2::5` also bans `2001:db8:1:2::6`. Set `ipv6Subnet` to
another prefix length (e.g. `56`), or `false` to count each address on its own.
`allowIps` and `blockIps` always match the exact address.

## Limits

- User agents are easy to fake. This stops lazy and honest bots, not determined ones.
- Bans and rate limits are kept in memory, per process. They reset on restart,
  and each server counts on its own when you run several. To keep bans across
  restarts, save `bans()` on shutdown (or each ban as it happens, from `onBan`) and replay them with `ban()`:

```js
writeFileSync('bans.json', JSON.stringify(defend.bans())); // a permanent ban's until is saved as null
// on start:
for (const { ip, until, reason } of JSON.parse(readFileSync('bans.json', 'utf8'))) defend.ban(ip, (until ?? Infinity) - Date.now(), reason);
```

## TypeScript

Types are included (`src/index.d.ts`), no `@types` package needed.

## Development

```sh
npm test
```

## License

MIT
