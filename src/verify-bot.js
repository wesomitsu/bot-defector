import { promises as dns } from 'node:dns';

// Search engines whose crawlers can be confirmed with a reverse DNS lookup:
// the IP's hostname must end in one of these domains and resolve back to the IP.
// https://developers.google.com/search/docs/crawling-indexing/verifying-googlebot
export const BOT_DOMAINS = {
  googlebot: ['.googlebot.com', '.google.com', '.googleusercontent.com'],
  bingbot: ['.search.msn.com'],
  applebot: ['.applebot.apple.com'],
  yandexbot: ['.yandex.ru', '.yandex.net', '.yandex.com'],
  baiduspider: ['.baidu.com', '.baidu.jp'],
  // Yahoo's crawler, let through as "Slurp" by the default user agent lists.
  slurp: ['.crawl.yahoo.net'],
};

// The verifiable bot a User-Agent claims to be, or null.
export function claimedBot(ua, domains = BOT_DOMAINS) {
  const value = String(ua ?? '').toLowerCase();
  return Object.keys(domains).find((name) => value.includes(name)) ?? null;
}

const sameIp = (a, b) => a.replace(/^::ffff:/i, '').toLowerCase() === b.replace(/^::ffff:/i, '').toLowerCase();

// Resolves true when ip reverse-resolves to a host under one of the bot's
// domains and that host resolves forward to the same ip. Lookup errors count as not verified.
// The reverse name is served by whoever owns the IP, so a fake bot could make it
// hang and hold its requests open; a check that takes longer than timeoutMs fails.
export async function verifyBot(ip, bot, { domains = BOT_DOMAINS, reverse = dns.reverse, lookup = dns.lookup, timeoutMs = 5000 } = {}) {
  const suffixes = domains[bot];
  if (!suffixes) return false;
  let timer;
  const timeout = new Promise((resolve) => { timer = setTimeout(resolve, timeoutMs, false); });
  try {
    return await Promise.race([lookupBot(ip, suffixes, reverse, lookup), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

async function lookupBot(ip, suffixes, reverse, lookup) {
  try {
    const hosts = await reverse(ip.replace(/^::ffff:/i, ''));
    for (const host of hosts) {
      const name = host.toLowerCase().replace(/\.$/, '');
      if (!suffixes.some((s) => name.endsWith(s))) continue;
      const addrs = await lookup(name, { all: true });
      if (addrs.some((a) => sameIp(a.address, ip))) return true;
    }
  } catch {}
  return false;
}
