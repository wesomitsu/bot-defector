import type { IncomingMessage, ServerResponse } from 'node:http';

export interface Verdict {
  ip: string;
  status: 403 | 429;
  reason: string;
  retryAfterMs?: number;
}

export interface Stats {
  allowed: number;
  blocked: number;
  reasons: Record<string, number>;
}

export interface Options {
  allowIps?: string[];
  blockIps?: string[];
  /** Number of proxies in front of the app (true = 1), read from X-Forwarded-For; or a header name ('cf-connecting-ip', 'forwarded'); or the proxies' IPs/CIDR ranges. */
  trustProxy?: boolean | number | string | string[];
  userAgents?: boolean | { block?: string[]; allow?: string[] };
  verifyBots?: boolean | {
    domains?: Record<string, string[]>;
    reverse?: (ip: string) => Promise<string[]>;
    lookup?: (host: string, options: { all: true }) => Promise<{ address: string }[]>;
    cacheMs?: number;
    /** A DNS check that takes longer than this counts as not verified (default 5000). */
    timeoutMs?: number;
  };
  /** headers: true sends RateLimit-Limit, RateLimit-Remaining and RateLimit-Reset. */
  rateLimit?: false | { limit?: number; windowMs?: number; headers?: boolean };
  requireBrowserHeaders?: boolean;
  traps?: (string | RegExp)[];
  banMs?: number;
  /** Prefix length that groups IPv6 clients for bans and the rate limit (default 64); false counts each address. */
  ipv6Subnet?: number | false;
  /** Ban a client for banMs after this many 429s in one rate-limit window (0 = off). */
  banAfterLimited?: number;
  /** Each automatic ban for a client banned before lasts this many times longer than its last one, up to maxBanMs (default 1 = off). */
  banGrowth?: number;
  /** Longest ban banGrowth can reach (default 7 days). */
  maxBanMs?: number;
  /** Extra limits per path (string prefix or RegExp on the decoded path), counted per client on top of rateLimit. */
  pathLimits?: { path: string | RegExp; limit: number; windowMs?: number; methods?: string[] }[];
  dryRun?: boolean;
  skip?: ((req: IncomingMessage) => boolean) | null;
  /** Called when a trap hit or banAfterLimited bans a client (not for ban()). until is ms since epoch. */
  onBan?: (ban: { ip: string; until: number; reason: string }, req: IncomingMessage) => void;
  onBlock?: (verdict: Verdict, req: IncomingMessage) => void;
  respond?: ((verdict: Verdict, req: IncomingMessage, res: ServerResponse) => void) | null;
}

export interface BotDefector {
  (req: IncomingMessage, res: ServerResponse, next?: (err?: unknown) => void): void;
  check(req: IncomingMessage): Verdict | null;
  /** reason (default 'manual') is kept for bans(). */
  ban(ip: string, ms?: number, reason?: string): void;
  /** forget: also drop the client's earlier bans, so banGrowth starts again from banMs. */
  unban(ip: string, options?: { forget?: boolean }): boolean;
  /** Replaces the allow and/or block lists; a list left out is kept. Throws on an invalid entry without changing anything. */
  setIpLists(lists: { allowIps?: string[]; blockIps?: string[] }): void;
  /** Current bans; until is ms since epoch; reason is the trap, 'banned: kept going after 429', or the one given to ban(). */
  bans(): { ip: string; until: number; reason: string }[];
  /** Puts back bans saved from bans(); until null (a permanent ban after JSON) is permanent, ended bans are skipped. Returns how many were restored. */
  restoreBans(list: { ip: string; until: number | null; reason?: string }[]): number;
  stats(options?: { reset?: boolean }): Stats;
}

export function botDefector(options?: Options): BotDefector;
export function clientIp(req: IncomingMessage, trustProxy?: boolean | number | string | string[]): string;
export function checkUserAgent(
  ua: string | undefined,
  lists?: { block?: string[]; allow?: string[] },
): { bot: boolean; reason: string | null };
export const BAD_AGENTS: string[];
export const GOOD_AGENTS: string[];
export function ipMatcher(entries?: string[]): (ip: string) => boolean;
export function parseIp(ip: string): { bits: 32 | 128; value: bigint } | null;
export function createRateLimiter(options?: { limit?: number; windowMs?: number; now?: () => number }): {
  hit(key: string): { count: number; limited: boolean; retryAfterMs: number; resetMs: number };
  sweep(): void;
  size(): number;
};
export function parseIpList(text: string): string[];
export function loadIpList(path: string): string[];
export const BOT_DOMAINS: Record<string, string[]>;
export function claimedBot(ua: string | undefined, domains?: Record<string, string[]>): string | null;
export function verifyBot(
  ip: string,
  bot: string,
  options?: {
    domains?: Record<string, string[]>;
    reverse?: (ip: string) => Promise<string[]>;
    lookup?: (host: string, options: { all: true }) => Promise<{ address: string }[]>;
    timeoutMs?: number;
  },
): Promise<boolean>;
