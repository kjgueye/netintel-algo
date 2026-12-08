// Pacing, cooldown, a short cache and egress failover for public sources that
// rate-limit PER CLIENT IP. Every agent using this service shares its outbound
// IPs, so one agent's burst spends the whole service's budget at that host — on
// 2026-11-04 a Mercator-routed agent resolved 22 CVEs (MITRE, then NVD) at up
// to 16 NVD requests per 30 s; NVD's keyless limit is 5 per 30 s, so the last
// 8 NVD calls came back 429 and the agent gave up (it got no Retry-After and a
// dead-end "nothing usable to return"). pacedFetch() below is the one entry point:
//
//   1. caches 2xx bodies for hosts with a TTL (CVE records do not change in 10
//      minutes) so identical URLs stop hitting the source at all;
//   2. paces hosts that PUBLISH a limit with a sliding window, per egress, so a
//      burst waits for a slot inside the deadline instead of getting banned. We
//      never invent a limit: any other host is sent to until it says stop, then
//      gets the time it asked for, or longer gaps if it keeps refusing without one;
//   3. has two egresses, `direct` (Railway's outbound IPs) and `relay` (a
//      Cloudflare Worker, src/utils/fetch-relay.ts). Each request takes the one
//      with the earliest free slot; a 429 cools only that (host, egress) pair and
//      the same request fails over to the other, for ANY host;
//   4. when every egress is out of budget, reports it so the route answers 429,
//      uncharged, WITH Retry-After and the host's limit. The time is the source's
//      own when it gives one (Retry-After, x-ratelimit-reset); see sourceWait();
//   5. attaches OUR key for hosts whose key only lifts the rate limit (NVD:
//      5 → 50 per 30 s). Keyed hosts stay on `direct`, with redirects off: the
//      limit follows the key rather than the IP, so a second egress adds nothing,
//      and the key must not travel anywhere it is not needed.
//
// Failover answers rate limits only. A 403 on the direct path is the source
// refusing us, and we never route around that (src/utils/source-usability.ts).
// The reverse is different: a 401/403 seen only through the relay says nothing about
// the direct path (some sites distrust datacenter ranges), so that one host leaves
// the relay for an hour (a 503: for a minute) and the request goes direct.
//
// Hosts not on the policy list and never seen answering 429 are untouched: no
// pacing, no cache, direct path — /web/fetch stays a transparent fetch for them.
//
// Fairness: the budget is shared by every customer. When two or more callers
// (payer wallet, else client IP) are active at a host on one egress in the same
// window, each may hold at most ceil(max / callers) of its slots — a burst from
// one agent waits behind its own share instead of starving everyone else.

import type { Request } from "express";
import { extractPayerFromRequest } from "../paid-call-logger.js";
import { safeFetch, type SafeFetchResult } from "./safe-fetch.js";
import { RelayFailure, makeRelayTransport, relayConfig } from "./fetch-relay.js";

export type Egress = "direct" | "relay";

export interface HostPolicy {
  host: string;
  /** Sliding window length in ms. */
  windowMs: number;
  /** Requests allowed per window without a key: the host's PUBLISHED limit. Omit when it has none. */
  maxRequests?: number;
  /** Requests allowed per window when `keyEnv` is set (leave headroom under the published cap). */
  keyedMaxRequests?: number;
  /** Env var holding our key for this host, and the header it travels in. */
  keyEnv?: string;
  keyHeader?: string;
  /** Cache 2xx bodies for this long (ms). Omit = no cache. */
  cacheTtlMs?: number;
  /** Human text for findings/errors, e.g. "5 requests per 30 s per IP without a key". */
  limitText: string;
}

export const HOST_POLICIES: readonly HostPolicy[] = [
  {
    host: "services.nvd.nist.gov",
    windowMs: 30_000,
    maxRequests: 5,
    keyedMaxRequests: 45,
    keyEnv: "NVD_API_KEY",
    keyHeader: "apiKey",
    cacheTtlMs: 10 * 60_000,
    limitText: "NVD allows 5 requests per rolling 30 s per client IP without an API key (50 with one)",
  },
  {
    // Published in its headers (ratelimit-policy: 25000;w=60). Cached like NVD so a
    // CVE batch costs the source one fetch per record.
    host: "cveawg.mitre.org",
    windowMs: 60_000,
    maxRequests: 25_000,
    cacheTtlMs: 10 * 60_000,
    limitText: "MITRE CVE Services publishes a limit of 25,000 requests per 60 s",
  },
  {
    // Published at api.first.org: 1000 requests per minute on public endpoints.
    host: "api.first.org",
    windowMs: 60_000,
    maxRequests: 1000,
    cacheTtlMs: 60 * 60_000,
    limitText: "FIRST publishes a limit of 1,000 requests per minute",
  },
];

/** Longest a route lets a request wait for a slot (stays well inside the 25 s fetch deadline). */
export const MAX_PACING_WAIT_MS = 12_000;
/** Ceiling for a cooldown that blocks a whole host, however long the source asks for. */
export const MAX_COOLDOWN_S = 120;
/**
 * Longest wait we honour from a source's headers, on one path. Past it we simply
 * ask again, so a misread unit or a bad header corrects itself within the hour.
 */
export const MAX_SOURCE_WAIT_S = 3600;
const PATH_COOLDOWNS_MAX = 5000;
/** First wait when a host answers 429 without a time and publishes no limit. Doubles while it keeps refusing. */
const ESTIMATE_BASE_S = 10;
/** A host that refused the relay (401/403) stays off it this long. */
export const RELAY_REFUSED_COOLDOWN_MS = 60 * 60_000;
/** After a relay outage (unreachable, bad secret, Cloudflare error) the direct path runs alone this long. */
export const RELAY_OUTAGE_COOLDOWN_MS = 60_000;
/** Every fetch attempt gets at least this long, even after a long wait for a slot. */
const MIN_ATTEMPT_MS = 5000;
const CACHE_MAX_ENTRIES = 500;
const CACHE_MAX_ENTRY_BYTES = 512 * 1024;
const CACHE_MAX_TOTAL_BYTES = 64 * 1024 * 1024;

/**
 * Policies LEARNED at runtime: the first 429 from a host not on the list above
 * starts tracking its cooldowns for the next hour. It gets no maxRequests: we do
 * not know its limit, and a guess only throttles a host that has room (MITRE
 * allows 25,000 a minute; a guessed 30 per 30 s was the tightest limit it had).
 * Expires on its own; a fresh 429 renews it.
 */
export const LEARNED_POLICY_TTL_MS = 60 * 60_000;
const learned = new Map<string, { policy: HostPolicy; expiresAt: number }>();

export function policyFor(hostname: string): HostPolicy | null {
  const h = hostname.toLowerCase().replace(/\.$/, "");
  const fixed = HOST_POLICIES.find((p) => p.host === h);
  if (fixed) return fixed;
  const l = learned.get(h);
  if (!l) return null;
  if (l.expiresAt <= clock()) {
    learned.delete(h);
    return null;
  }
  return l.policy;
}

/** Register (or renew) a learned policy for a host that just answered 429. */
export function learnRateLimitedHost(hostname: string): HostPolicy {
  const h = hostname.toLowerCase().replace(/\.$/, "");
  const existing = learned.get(h);
  const policy: HostPolicy = existing?.policy ?? {
    host: h,
    windowMs: 30_000,
    limitText: "no published limit known; it answered 429 recently",
  };
  learned.set(h, { policy, expiresAt: clock() + LEARNED_POLICY_TTL_MS });
  return policy;
}

export function policyLimit(p: HostPolicy, env: NodeJS.ProcessEnv = process.env): { max: number; keyed: boolean } {
  const keyed = !!(p.keyEnv && p.keyedMaxRequests && env[p.keyEnv]);
  return { max: keyed ? (p.keyedMaxRequests as number) : (p.maxRequests ?? Infinity), keyed };
}

/** Extra request headers for the policy host (our key), or {} — never logged, never echoed. */
export function policyHeaders(p: HostPolicy, env: NodeJS.ProcessEnv = process.env): Record<string, string> {
  if (p.keyEnv && p.keyHeader && env[p.keyEnv]) return { [p.keyHeader]: env[p.keyEnv] as string };
  return {};
}

// --- Sliding-window limiter with reservations (concurrent callers queue, never over-run) ---

interface HostState {
  /** Ascending request timestamps, including reservations in the near future. */
  stamps: number[];
  /** The same stamps split per caller (payer wallet, else client IP) for fair sharing. */
  callers: Map<string, number[]>;
  cooledUntil: number;
  /** Whose time cooledUntil is. */
  cooledFrom: "source" | "estimate";
  /** 429s in a row with no success between them. */
  strikes: number;
}

const states = new Map<string, HostState>();
let clock: () => number = () => Date.now();
let sleeper: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms));
let relayDownUntil = 0;

/**
 * Waits a source announced, per path. Per path because one host can run separate
 * quotas: Blockscout's /api allows 10 calls an hour while its /api/v2 allows 10 a
 * second, so an /api reset 20 minutes away must not block /api/v2.
 */
const pathCooldowns = new Map<string, { until: number; limit: number | null }>();
const pathKey = (host: string, egress: Egress, path: string): string => `${host}|${egress}|${path}`;

function stateFor(host: string, egress: Egress): HostState {
  const key = `${host}|${egress}`;
  let s = states.get(key);
  if (!s) {
    s = { stamps: [], callers: new Map(), cooledUntil: 0, cooledFrom: "source", strikes: 0 };
    states.set(key, s);
  }
  return s;
}

/** Who is asking, for fair sharing: the paying wallet when the request carries one, else the client IP. */
export function callerKeyFor(req: Request): string {
  const payer = extractPayerFromRequest(req);
  return payer ? `payer:${payer.toLowerCase()}` : `ip:${req.ip ?? "?"}`;
}

function prune(s: HostState, now: number, windowMs: number): void {
  s.stamps = s.stamps.filter((t) => now - t < windowMs);
  for (const [k, arr] of s.callers) {
    const kept = arr.filter((t) => now - t < windowMs);
    if (kept.length) s.callers.set(k, kept);
    else s.callers.delete(k);
  }
}

/** Earliest moment `caller` may send its next request to `p` over `egress` (absolute clock ms). */
function nextSlotAt(p: HostPolicy, env: NodeJS.ProcessEnv, caller: string, egress: Egress, path?: string): number {
  const now = clock();
  const s = stateFor(p.host, egress);
  prune(s, now, p.windowMs);
  const { max } = policyLimit(p, env);
  let at = now;
  if (s.stamps.length >= max) at = Math.max(at, s.stamps[s.stamps.length - max] + p.windowMs);
  // Fair share: with N active callers nobody holds more than ceil(max / N) slots per window.
  const own = s.callers.get(caller) ?? [];
  let others = 0;
  for (const k of s.callers.keys()) if (k !== caller) others++;
  if (others > 0) {
    const share = Math.max(1, Math.ceil(max / (others + 1)));
    if (own.length >= share) at = Math.max(at, own[own.length - share] + p.windowMs);
  }
  if (s.cooledUntil > at) at = s.cooledUntil;
  const pathCool = path ? pathCooldowns.get(pathKey(p.host, egress, path)) : undefined;
  if (pathCool && pathCool.until > at) at = pathCool.until;
  return at;
}

/** When the next request to `p` may go out: 0 = now, else ms to wait. Does not reserve. */
export function slotWaitMs(
  p: HostPolicy,
  env: NodeJS.ProcessEnv = process.env,
  caller = "anon",
  egress: Egress = "direct",
  path?: string,
): number {
  return Math.max(0, nextSlotAt(p, env, caller, egress, path) - clock());
}

export type SlotResult = { ok: true; waitedMs: number } | { ok: false; retryAfterSeconds: number };

/**
 * Reserve the next slot at `p` for `caller` and wait for it, unless the wait
 * exceeds `maxWaitMs` — then the route should answer 429 with `retryAfterSeconds`.
 * The reservation is taken BEFORE sleeping so concurrent callers queue behind
 * each other instead of all seeing an empty window.
 */
export async function acquireSlot(
  p: HostPolicy,
  maxWaitMs: number,
  env: NodeJS.ProcessEnv = process.env,
  caller = "anon",
  egress: Egress = "direct",
  path?: string,
): Promise<SlotResult> {
  const at = nextSlotAt(p, env, caller, egress, path);
  const wait = Math.max(0, at - clock());
  if (wait > maxWaitMs) return { ok: false, retryAfterSeconds: Math.max(1, Math.ceil(wait / 1000)) };
  // No limit to count against means nothing to reserve.
  if (Number.isFinite(policyLimit(p, env).max)) {
    const s = stateFor(p.host, egress);
    s.stamps.push(at);
    s.stamps.sort((a, b) => a - b);
    const own = s.callers.get(caller) ?? [];
    own.push(at);
    own.sort((a, b) => a - b);
    s.callers.set(caller, own);
  }
  if (wait > 0) await sleeper(wait);
  return { ok: true, waitedMs: wait };
}

/** The source answered 429: nothing goes to it over this egress until the cooldown passes. */
export function noteUpstreamRateLimit(
  p: HostPolicy,
  retryAfterSeconds: number,
  egress: Egress = "direct",
  from: "source" | "estimate" = "source",
): void {
  const s = stateFor(p.host, egress);
  const until = clock() + Math.min(MAX_COOLDOWN_S, Math.max(1, retryAfterSeconds)) * 1000;
  if (until >= s.cooledUntil) {
    s.cooledUntil = until;
    s.cooledFrom = from;
  }
}

function retryAfterSeconds(header: string | null | undefined): number | null {
  if (!header) return null;
  const t = header.trim();
  if (/^\d+$/.test(t)) return Number(t);
  const when = Date.parse(t);
  return Number.isNaN(when) ? null : (when - clock()) / 1000;
}

const clampWait = (n: number): number => Math.min(MAX_SOURCE_WAIT_S, Math.max(1, Math.ceil(n)));

/**
 * Seconds from a Retry-After header (delta-seconds or an HTTP-date), clamped to
 * [1, MAX_SOURCE_WAIT_S]; `fallbackSeconds` when absent or unparseable.
 */
export function parseRetryAfter(header: string | null | undefined, fallbackSeconds: number): number {
  return clampWait(retryAfterSeconds(header) ?? fallbackSeconds);
}

const RESET_HEADERS = ["x-ratelimit-reset", "ratelimit-reset", "x-rate-limit-reset"];
const REMAINING_HEADERS = ["x-ratelimit-remaining", "ratelimit-remaining", "x-rate-limit-remaining"];
const LIMIT_HEADERS = ["x-ratelimit-limit", "ratelimit-limit", "x-rate-limit-limit"];

function firstHeader(headers: Headers, names: string[]): string | null {
  for (const n of names) {
    const v = headers.get(n);
    if (v !== null) return v;
  }
  return null;
}

/**
 * Seconds until a reset header's moment, or null if it is not a usable future time.
 * The header has no standard unit: epoch seconds (GitHub), epoch milliseconds, delta
 * seconds (the IETF draft), or delta MILLISECONDS (Blockscout, checked against the
 * clock: 1513648 at 21:34:46 lands on 22:00:00). Over a day of "seconds" is taken as
 * milliseconds. A wrong guess costs at most MAX_SOURCE_WAIT_S on one path.
 */
function resetSeconds(raw: string, host: string): number | null {
  const v = Number(raw.trim());
  if (!Number.isFinite(v) || v <= 0) return null;
  const nowS = clock() / 1000;
  let seconds: number;
  if (v >= 1e11) seconds = v / 1000 - nowS;
  else if (v >= 1e9) seconds = v - nowS;
  else if (v > 86_400 || /(^|\.)blockscout\.com$/i.test(host)) seconds = v / 1000;
  else seconds = v;
  return seconds > 0 ? seconds : null;
}

export interface SourceWait {
  seconds: number;
  /** Where the time came from. "estimate" means the source gave none and this is our guess. */
  from: "retry-after" | "reset-header" | "estimate";
  /** The quota the source reports, when it reports one. */
  limit: number | null;
}

/** How long a 429 really means, read from the source's own headers when it sends them. */
export function sourceWait(headers: Headers, host: string, fallbackSeconds: number): SourceWait {
  const rawLimit = Number(firstHeader(headers, LIMIT_HEADERS));
  const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? rawLimit : null;

  const retryAfter = retryAfterSeconds(headers.get("retry-after"));
  if (retryAfter !== null) return { seconds: clampWait(retryAfter), from: "retry-after", limit };

  // Calls still remaining means this 429 is not about that counter, so its reset says nothing.
  const reset = firstHeader(headers, RESET_HEADERS);
  const remaining = firstHeader(headers, REMAINING_HEADERS);
  if (reset !== null && (remaining === null || Number(remaining) <= 0)) {
    const seconds = resetSeconds(reset, host);
    if (seconds !== null) return { seconds: clampWait(seconds), from: "reset-header", limit };
  }
  return { seconds: clampWait(fallbackSeconds), from: "estimate", limit };
}

/**
 * Remember a 429. A reset header describes a quota counter: more calls are futile
 * but harmless, and other paths may be fine, so it cools this path only. Retry-After
 * and our own estimate also cool the host, up to MAX_COOLDOWN_S.
 */
function noteSourceWait(p: HostPolicy, wait: SourceWait, egress: Egress, path: string): void {
  if (wait.from !== "reset-header") noteUpstreamRateLimit(p, wait.seconds, egress, wait.from === "estimate" ? "estimate" : "source");
  if (wait.from === "estimate" || (wait.from === "retry-after" && wait.seconds <= MAX_COOLDOWN_S)) return;
  const now = clock();
  if (pathCooldowns.size >= PATH_COOLDOWNS_MAX) {
    for (const [k, v] of pathCooldowns) if (v.until <= now) pathCooldowns.delete(k);
    // Map iteration order = insertion order → the oldest entry goes first.
    if (pathCooldowns.size >= PATH_COOLDOWNS_MAX) pathCooldowns.delete(pathCooldowns.keys().next().value as string);
  }
  pathCooldowns.set(pathKey(p.host, egress, path), { until: now + wait.seconds * 1000, limit: wait.limit });
}

// --- Short response cache for policy hosts (2xx bodies only) ---

export interface CachedFetch {
  status: number;
  finalUrl: string;
  contentType: string;
  bytes: Buffer;
  fetchedAt: number;
}

const cache = new Map<string, CachedFetch>();
let cacheBytes = 0;

export function cacheGet(p: HostPolicy, url: string): { entry: CachedFetch; ageMs: number } | null {
  if (!p.cacheTtlMs) return null;
  const e = cache.get(url);
  if (!e) return null;
  const age = clock() - e.fetchedAt;
  if (age >= p.cacheTtlMs) {
    cache.delete(url);
    cacheBytes -= e.bytes.length;
    return null;
  }
  return { entry: e, ageMs: age };
}

export function cachePut(p: HostPolicy, url: string, entry: Omit<CachedFetch, "fetchedAt">): void {
  if (!p.cacheTtlMs || entry.status < 200 || entry.status >= 300 || entry.bytes.length > CACHE_MAX_ENTRY_BYTES) return;
  const prev = cache.get(url);
  if (prev) cacheBytes -= prev.bytes.length;
  cache.set(url, { ...entry, fetchedAt: clock() });
  cacheBytes += entry.bytes.length;
  // Map iteration order = insertion order → the oldest entries go first.
  for (const [k, v] of cache) {
    if (cache.size <= CACHE_MAX_ENTRIES && cacheBytes <= CACHE_MAX_TOTAL_BYTES) break;
    cache.delete(k);
    cacheBytes -= v.bytes.length;
  }
}

// --- pacedFetch: the one entry point for routes that fetch caller-supplied URLs ---

export interface PacedFetchOptions {
  /** callerKeyFor(req) — who is asking, for fair sharing. */
  caller: string;
  headers: Record<string, string>;
  timeoutMs: number;
  maxRedirects: number;
  maxBytes: number;
  /** Serve and store the host's short body cache. Monitors pass false: they must see the live page. */
  cache: boolean;
}

export interface PacedFetchOk {
  kind: "ok";
  status: number;
  finalUrl: string;
  contentType: string;
  bytes: Buffer;
  truncated: boolean;
  headers: Headers;
  policy: HostPolicy | null;
  egress: Egress;
  cachedAgeMs: number | null;
  pacedMs: number;
}

export interface PacedFetchRateLimited {
  kind: "rate_limited";
  retryAfterSeconds: number;
  host: string;
  /** The limit as we knew it when the request started; null for a host first seen answering 429 now. */
  limitText: string | null;
  /** True when a source said 429 during this request; false when we refused before calling it. */
  upstream429: boolean;
  finalUrl: string | null;
  /** ISO time matching retryAfterSeconds. */
  retryAt: string;
  /** source = the source's own time; estimate = it gave none; pacing = our budget window, no 429 involved. */
  retryAfterFrom: "source" | "estimate" | "pacing";
  /** The quota the source reports, when it reports one. */
  quotaLimit: number | null;
}

export type PacedFetchOutcome = PacedFetchOk | PacedFetchRateLimited;

function egressesFor(keyed: boolean, env: NodeJS.ProcessEnv): Egress[] {
  return !keyed && relayConfig(env) && clock() >= relayDownUntil ? ["direct", "relay"] : ["direct"];
}

function earliestEgress(p: HostPolicy, options: Egress[], env: NodeJS.ProcessEnv, caller: string, path: string): Egress {
  let best = options[0];
  let bestWait = slotWaitMs(p, env, caller, best, path);
  for (const e of options.slice(1)) {
    const wait = slotWaitMs(p, env, caller, e, path);
    if (wait < bestWait) {
      best = e;
      bestWait = wait;
    }
  }
  return best;
}

/**
 * Fetch `url` through the cache, the pacing window and whichever egress has
 * budget. Throws exactly what safeFetch throws for a direct failure
 * (ValidationError, FetchProblem, timeouts, transport errors); relay failures
 * never reach the caller. A rate limit is an outcome, not an exception.
 */
export async function pacedFetch(
  url: URL,
  opts: PacedFetchOptions,
  env: NodeJS.ProcessEnv = process.env,
): Promise<PacedFetchOutcome> {
  const started = clock();
  const knownPolicy = policyFor(url.hostname);
  let policy = knownPolicy;

  if (policy && opts.cache) {
    const hit = cacheGet(policy, url.href);
    if (hit) {
      const over = hit.entry.bytes.length > opts.maxBytes;
      return {
        kind: "ok",
        status: hit.entry.status,
        finalUrl: hit.entry.finalUrl,
        contentType: hit.entry.contentType,
        bytes: over ? hit.entry.bytes.subarray(0, opts.maxBytes) : hit.entry.bytes,
        truncated: over,
        headers: new Headers(),
        policy,
        egress: "direct",
        cachedAgeMs: hit.ageMs,
        pacedMs: 0,
      };
    }
  }

  const keyHeaders = policy ? policyHeaders(policy, env) : {};
  const keyed = Object.keys(keyHeaders).length > 0;
  const maxWait = Math.min(MAX_PACING_WAIT_MS, Math.max(0, opts.timeoutMs - MIN_ATTEMPT_MS));
  const untried = new Set<Egress>(egressesFor(keyed, env));
  let pacedMs = 0;
  const seen = new Map<Egress, SourceWait>();
  let finalUrl: string | null = null;

  while (untried.size > 0) {
    // No policy means this host has never rate-limited us: direct, unpaced.
    let egress: Egress = "direct";
    if (policy) {
      egress = earliestEgress(policy, [...untried], env, opts.caller, url.pathname);
      const slot = await acquireSlot(policy, Math.max(0, maxWait - pacedMs), env, opts.caller, egress, url.pathname);
      if (!slot.ok) break;
      pacedMs += slot.waitedMs;
    }
    untried.delete(egress);

    const attemptMs = Math.max(MIN_ATTEMPT_MS, opts.timeoutMs - (clock() - started));
    const relay = egress === "relay" ? relayConfig(env) : null;
    let r: SafeFetchResult;
    try {
      r = await safeFetch(url, {
        headers: { ...opts.headers, ...keyHeaders },
        timeoutMs: attemptMs,
        maxRedirects: keyed ? 0 : opts.maxRedirects,
        maxBytes: opts.maxBytes,
        ...(relay ? { transport: makeRelayTransport(relay, attemptMs) } : {}),
      });
    } catch (err) {
      if (!(err instanceof RelayFailure)) throw err;
      if (err.outage) {
        relayDownUntil = clock() + RELAY_OUTAGE_COOLDOWN_MS;
        console.error(`Fetch relay out of service for ${RELAY_OUTAGE_COOLDOWN_MS / 1000} s: ${err.message}`);
      } else if (policy) {
        noteUpstreamRateLimit(policy, RELAY_OUTAGE_COOLDOWN_MS / 1000, "relay");
      }
      continue;
    }

    if (r.status === 429) {
      policy = policy ?? learnRateLimitedHost(url.hostname);
      // With no invented limit to slow us down, a host that keeps refusing without
      // saying for how long gets longer gaps. Calls already in flight when the first
      // 429 landed are one refusal, not several.
      const state = stateFor(policy.host, egress);
      if (clock() >= state.cooledUntil) state.strikes++;
      const base = knownPolicy?.maxRequests ? Math.round(knownPolicy.windowMs / 1000) : ESTIMATE_BASE_S;
      const wait = sourceWait(r.headers, url.hostname, base * 2 ** (Math.min(state.strikes, 8) - 1));
      noteSourceWait(policy, wait, egress, url.pathname);
      seen.set(egress, wait);
      finalUrl = r.finalUrl;
      continue;
    }

    if (egress === "relay" && policy && (r.status === 401 || r.status === 403 || r.status === 503)) {
      // A 503 may only be a brief outage at the source, so it costs a minute, not the hour.
      const benchMs = r.status === 503 ? RELAY_OUTAGE_COOLDOWN_MS : RELAY_REFUSED_COOLDOWN_MS;
      const s = stateFor(policy.host, "relay");
      s.cooledUntil = Math.max(s.cooledUntil, clock() + benchMs);
      continue;
    }

    if (policy) stateFor(policy.host, egress).strikes = 0;
    if (opts.cache && policy && !r.truncated && r.bytes.length > 0) {
      cachePut(policy, url.href, { status: r.status, finalUrl: r.finalUrl, contentType: r.contentType, bytes: r.bytes });
    }
    return {
      kind: "ok",
      status: r.status,
      finalUrl: r.finalUrl,
      contentType: r.contentType,
      bytes: r.bytes,
      truncated: r.truncated,
      headers: r.headers,
      policy,
      egress,
      cachedAgeMs: null,
      pacedMs,
    };
  }

  // Out of options: come back when the first egress that is still in service frees up.
  const live = egressesFor(keyed, env);
  let soonest: Egress = live[0];
  let waitMs = policy ? slotWaitMs(policy, env, opts.caller, soonest, url.pathname) : 1000;
  for (const e of live.slice(1)) {
    const w = policy ? slotWaitMs(policy, env, opts.caller, e, url.pathname) : 1000;
    if (w < waitMs) {
      soonest = e;
      waitMs = w;
    }
  }
  const retryAfterSeconds = Math.max(1, Math.ceil(waitMs / 1000));
  const said = seen.get(soonest);
  const remembered = policy ? pathCooldowns.get(pathKey(policy.host, soonest, url.pathname)) : undefined;
  const fromRemembered = !!remembered && remembered.until >= clock() + waitMs - 1000;
  const hostCool = policy ? stateFor(policy.host, soonest) : null;
  const fromHostCool = !!hostCool && hostCool.cooledUntil > clock() && hostCool.cooledUntil >= clock() + waitMs - 1000;
  return {
    kind: "rate_limited",
    retryAfterSeconds,
    host: url.hostname,
    limitText: knownPolicy?.limitText ?? null,
    upstream429: seen.size > 0,
    finalUrl,
    retryAt: new Date(clock() + retryAfterSeconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    retryAfterFrom: said
      ? said.from === "estimate"
        ? "estimate"
        : "source"
      : fromRemembered
        ? "source"
        : fromHostCool
          ? (hostCool as HostState).cooledFrom
          : "pacing",
    quotaLimit: said?.limit ?? (fromRemembered ? remembered.limit : null),
  };
}

/** Findings for the response: how pacing shaped this answer. */
export function pacingFindings(o: PacedFetchOk): Array<{ rule: string; detail: string }> {
  const out: Array<{ rule: string; detail: string }> = [];
  if (o.cachedAgeMs !== null && o.policy) {
    out.push({
      rule: "cached",
      detail: `served from a ${Math.round(o.cachedAgeMs / 1000)} s-old copy — ${o.policy.limitText}, so identical URLs are cached for ${Math.round((o.policy.cacheTtlMs ?? 0) / 60000)} min`,
    });
  }
  if (o.pacedMs > 0 && o.policy) {
    out.push({ rule: "paced", detail: `waited ${o.pacedMs} ms for a request slot at ${o.policy.host} (${o.policy.limitText})` });
  }
  if (o.egress === "relay") {
    out.push({
      rule: "secondary_egress",
      detail: "fetched through our secondary network path because the primary is rate-limited at this host; the source may answer differently by network",
    });
  }
  return out;
}

/** The 429 body every route answers with. `note` is a route-specific sentence. */
export function rateLimitedBody(o: PacedFetchRateLimited, url: string, note = ""): Record<string, unknown> {
  const n = o.retryAfterSeconds;
  const quota = o.quotaLimit ? ` It reports a limit of ${o.quotaLimit} for this period.` : "";
  const fromSource = o.retryAfterFrom === "source";
  const shared = "It limits requests per client IP and every agent using this service shares the same outbound IPs.";
  const opening = o.upstream429
    ? `The source returned HTTP 429 (rate limited)${o.limitText && !fromSource ? ` — ${o.limitText}` : ""}.${quota} ${shared}`
    : fromSource
      ? `${o.host} already told us this request is over its limit.${quota} ${shared} We did not call it again.`
      : `${o.host} is rate-limited${o.limitText ? `: ${o.limitText}` : ""}, and every agent using this service shares the same outbound IPs — that budget is spent right now.`;
  const longWait = n >= 120 ? ` (about ${Math.round(n / 60)} min, at ${o.retryAt})` : "";
  const when =
    o.retryAfterFrom === "source"
      ? `Retry after ${n} s${longWait}: that time comes from the source itself, so retrying sooner will not help.`
      : o.retryAfterFrom === "estimate"
        ? `Retry after ${n} s and space your calls to this host. That is our estimate, because the source gave no time.`
        : `Retry after ${n} s and space your calls to this host.`;
  return {
    error: `${opening} ${when}${note ? ` ${note}` : ""} You were not charged.`,
    code: "SOURCE_RATE_LIMITED",
    ...(o.upstream429 ? { upstream_status: 429 } : {}),
    retry_after_seconds: n,
    retry_at: o.retryAt,
    retry_after_source: o.retryAfterFrom,
    source_host: o.host,
    ...(o.limitText ? { source_limit: o.limitText } : {}),
    ...(o.quotaLimit ? { source_quota_limit: o.quotaLimit } : {}),
    url,
    ...(o.finalUrl ? { final_url: o.finalUrl } : {}),
  };
}

// Names the configuration only; the URL and the secret are never logged.
console.log(`Fetch egress: ${relayConfig() ? "direct + relay" : "direct only"}`);

// --- Test hooks ---

export function __resetSourcePacing(): void {
  states.clear();
  learned.clear();
  pathCooldowns.clear();
  cache.clear();
  cacheBytes = 0;
  relayDownUntil = 0;
  clock = () => Date.now();
  sleeper = (ms) => new Promise((r) => setTimeout(r, ms));
}

/** Inject a clock (and optionally an instant sleeper) so tests never wait. */
export function __setPacingClock(now: (() => number) | null, sleep?: (ms: number) => Promise<void>): void {
  clock = now ?? (() => Date.now());
  sleeper = sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
}

export function __cacheStats(): { entries: number; bytes: number } {
  return { entries: cache.size, bytes: cacheBytes };
}
