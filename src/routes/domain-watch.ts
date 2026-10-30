import { Router, type Request, type Response } from "express";
import { createHash } from "node:crypto";
import { validateDomain, ValidationError } from "../utils/validators.js";
import { pickRequestParam } from "../utils/field-aliases.js";
import { timeouts } from "../config.js";
import { runDnsLookup } from "./dns.js";
import { runEmailAuth } from "./email-auth.js";
import { runSslAnalyze } from "./ssl.js";
import { runCertTransparency } from "./cert-transparency.js";
import { runWhoisRdap } from "./whois-rdap.js";
import { runTyposquat } from "./typosquat.js";
import { nsPresence, queryDns, RECORD_TYPES } from "../utils/dns-resolvers.js";
import { safeFetch } from "../utils/safe-fetch.js";
import { classifySectionFailure, sectionFailure, type SectionFailure } from "../utils/section-failure.js";
import {
  WATCH_LIMITS,
  createWatchStore,
  namespaceHash,
  resolveWatchNamespace,
  validateWatchId,
  watchKey,
  type WatchRecord,
  type WatchStore,
} from "../utils/watch-store.js";

export const domainWatchRouter = Router();

// /domain/watch — "did anything about this domain change since I last looked?".
// Up to seven checks run concurrently, each reduced to a small deterministic STATE
// object (sorted, lower-cased, no TTLs). The merged state is stored per (caller
// namespace, domain); the response carries field-level changes + closed-list alerts.
// Contract and billing rules: WATCH-BATCH-HANDOFF.md, specs/34-domain-watch.md.
//
// Billing: >= 1 check available → 200 billed (NXDOMAIN is a valid baseline:
// dns.exists=false). Every requested check failed → 502, uncharged, with last_known.
//
// Deadlines: each check races its own deadline (clamped to timeouts.domainWatch), all
// concurrently, so the slowest check — CT, 12 s — bounds the call; typosquat (opt-in,
// 6 s) never extends it. A failed check is reported as a failed section and its
// STORED state is kept, so the next good check still diffs against real data.

// --- Types ---

interface Finding {
  rule: string;
  detail: string;
}

type CheckName = "dns" | "email" | "tls" | "http" | "whois" | "ct" | "typosquat";
type Severity = "critical" | "warning" | "info";
type State = Record<string, unknown>;

interface Change {
  field: string;
  before: unknown;
  after: unknown;
}

interface Alert {
  code: string;
  severity: Severity;
  detail: string;
  state?: true;
  certs?: Array<{ issuer: string; not_before: string; names: string[] }>;
  domains?: string[];
}

interface CheckOutcome {
  /** State as returned to the caller (may omit big stored-only fields). */
  shown: State;
  /** State as stored for the next comparison. */
  stored: State;
  /** Extra data for alerts that is not part of the state. */
  newCerts?: Array<{ id: string; issuer: string; not_before: string; names: string[] }>;
}

// --- Constants ---

const CHECK_ORDER: CheckName[] = ["dns", "email", "tls", "http", "whois", "ct", "typosquat"];
const DEFAULT_CHECKS: CheckName[] = ["dns", "email", "tls", "http", "whois", "ct"];
const DOMAIN_ALIASES = ["domain", "host", "name", "target"];
const WATCH_ID_ALIASES = ["watch_id", "watch", "job_id"];

const BASIC_DEADLINE_MS = 6000;
const SSL_DEADLINE_MS = Math.max(timeouts.ssl, 8000);
const CT_LIMIT = 500;
const CT_NEW_MARGIN_MS = 3 * 24 * 3600_000;
const CT_NAMES_STORED_MAX = 3000;
const CT_NAMES_SHOWN_MAX = 200;
const TYPOSQUAT_LIMIT = 50; // runTyposquat rejects anything above 50
const HTTP_BODY_BYTES = 262_144;
const HTTP_HASH_BYTES = 50 * 1024;
const LIST_CAP = 20;
const DAY_MS = 86_400_000;

const USER_AGENT = "Mozilla/5.0 (compatible; NetIntel-DomainWatch/1.0; +https://netintel.dev)";

const SEVERITY: Record<string, Severity> = {
  ns_changed: "critical",
  domain_on_hold: "critical",
  domain_dropped: "critical",
  cert_expired: "critical",
  domain_expired: "critical",
  dmarc_removed: "critical",
  spf_removed: "critical",
  http_down: "critical",
  a_record_rotated: "info",
  dmarc_policy_strengthened: "info",
  cert_renewed: "info",
  domain_registered: "info",
};

const INSTRUCTIVE_DOMAIN_400 =
  "domain is required — pass a bare domain via ?domain=example.com&watch_id=my-job. Also accepted: host, name, target. " +
  "First call stores the baseline; repeat with the same watch_id to learn what changed.";

const BASELINE_NOTE =
  "Baseline stored. Call again with the same watch_id (e.g. from a cron) to get changed true/false, field-level changes and alerts. " +
  "Alerts flagged state:true (expiry, domain on hold) repeat on every call by design.";

// --- Store (swappable for tests) ---

let store: WatchStore = createWatchStore();
console.log(`Watch-store storage (domain-watch): ${store.describe()}`);

/** Test hook: inject an in-memory (or throwing) store. */
export function __setWatchStore(s: WatchStore): void {
  store = s;
}

// --- Helpers ---

const sha256 = (data: string): string => createHash("sha256").update(data).digest("hex");

class TimeoutError extends Error {
  constructor(ms: number) {
    super(`no answer within ${ms} ms`);
    this.name = "TimeoutError";
  }
}

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout>;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new TimeoutError(ms)), ms);
  });
  return Promise.race([p.finally(() => clearTimeout(timer)), deadline]);
}

function parseBool(raw: unknown, name: string): boolean {
  if (raw === undefined) return false;
  if (typeof raw === "boolean") return raw;
  if (typeof raw === "string") {
    const v = raw.trim().toLowerCase();
    if (["true", "1", "yes", "on"].includes(v)) return true;
    if (["false", "0", "no", "off", ""].includes(v)) return false;
  }
  throw new ValidationError(`${name} must be true or false`);
}

function parseChecks(raw: unknown): CheckName[] {
  if (raw === undefined || raw === null || (typeof raw === "string" && raw.trim() === "")) return DEFAULT_CHECKS;
  if (typeof raw !== "string") throw new ValidationError(`checks must be a comma list from ${CHECK_ORDER.join(", ")}`);
  const wanted = new Set<string>();
  for (const part of raw.split(",")) {
    const p = part.trim().toLowerCase();
    if (p === "") continue;
    if (!(CHECK_ORDER as string[]).includes(p)) {
      throw new ValidationError(`unknown check "${p.slice(0, 40)}" — checks must be a comma list from ${CHECK_ORDER.join(", ")}`);
    }
    wanted.add(p);
  }
  if (wanted.size === 0) return DEFAULT_CHECKS;
  return CHECK_ORDER.filter((c) => wanted.has(c));
}

const norm = (s: unknown): string => String(s ?? "").trim().toLowerCase().replace(/\.$/, "");
const uniqSorted = (xs: Array<string | null | undefined>): string[] =>
  [...new Set(xs.filter((x): x is string => typeof x === "string" && x !== ""))].sort();

function isoOrNull(v: unknown): string | null {
  if (typeof v !== "string" || v === "") return null;
  const t = new Date(v).getTime();
  if (Number.isNaN(t)) return v;
  return new Date(t).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function daysUntil(iso: unknown): number | null {
  if (typeof iso !== "string") return null;
  const t = new Date(iso).getTime();
  return Number.isNaN(t) ? null : Math.floor((t - Date.now()) / DAY_MS);
}

function sameSet(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

function setDelta(before: string[], after: string[]): { removed: string[]; added: string[] } {
  const b = new Set(before);
  const a = new Set(after);
  return { removed: before.filter((x) => !a.has(x)), added: after.filter((x) => !b.has(x)) };
}

/** share of the larger set that both sets have in common (0 when either is empty). */
function overlap(a: string[], b: string[]): number {
  if (a.length === 0 || b.length === 0) return 0;
  const bs = new Set(b);
  const common = a.filter((x) => bs.has(x)).length;
  return common / Math.max(a.length, b.length);
}

const arr = (v: unknown): string[] => (Array.isArray(v) ? (v as string[]) : []);
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);

// --- Check runners: each returns { shown, stored } or throws ---

async function checkDns(domain: string): Promise<CheckOutcome> {
  const [lookup, presence, wwwCname, wwwA] = await Promise.all([
    runDnsLookup(domain),
    nsPresence(domain, BASIC_DEADLINE_MS).catch(() => "unknown" as const),
    queryDns(`www.${domain}`, RECORD_TYPES.CNAME),
    queryDns(`www.${domain}`, RECORD_TYPES.A),
  ]);
  const r = lookup.records;
  const state: State = {
    exists: presence !== "available",
    a: uniqSorted(r.A.map(norm)),
    aaaa: uniqSorted(r.AAAA.map(norm)),
    ns: uniqSorted(r.NS.map(norm)),
    mx: uniqSorted(r.MX.filter((m) => norm(m.exchange) !== "").map((m) => `${m.priority} ${norm(m.exchange)}`)),
    cname: r.CNAME.length > 0 ? norm(r.CNAME[0]) : null,
    // SPF and DMARC belong to the email check.
    txt: uniqSorted(r.TXT.filter((t) => !/^\s*v=(spf1|dmarc1)\b/i.test(t)).map((t) => t.trim())),
    www_cname: wwwCname.length > 0 ? norm(wwwCname[0].data) || null : null,
    www_a: uniqSorted(wwwA.map((a) => norm(a.address))),
  };
  return { shown: state, stored: state };
}

async function checkEmail(domain: string): Promise<CheckOutcome> {
  const e = await runEmailAuth(domain);
  const policy = e.dmarc.policy ? e.dmarc.policy.toLowerCase() : null;
  const state: State = {
    spf: e.spf.record ?? null,
    dmarc: e.dmarc.record ?? null,
    dmarc_policy: policy === "none" || policy === "quarantine" || policy === "reject" ? policy : null,
    dkim_selectors_found: uniqSorted(e.dkim.records.map((d) => norm(d.selector))),
  };
  return { shown: state, stored: state };
}

/** Failures that mean "there is no working TLS here" (a fact), not "we could not check". */
function isNoTlsFailure(err: unknown): boolean {
  const f = classifySectionFailure(err);
  return f.error === "tls_failed" || f.error === "connection_failed" || f.error === "dns_unresolvable";
}

const NO_TLS: State = {
  handshake_ok: false,
  fingerprint: null,
  issuer: null,
  subject: null,
  not_before: null,
  not_after: null,
  sans: [],
  chain_valid: null,
  grade: null,
};

async function checkTls(domain: string): Promise<CheckOutcome> {
  let s;
  try {
    s = await runSslAnalyze(domain, 443);
  } catch (err) {
    if (isNoTlsFailure(err)) return { shown: { ...NO_TLS }, stored: { ...NO_TLS } };
    throw err;
  }
  const c = s.certificate;
  const state: State = {
    handshake_ok: true,
    fingerprint: c.serial_number ? norm(c.serial_number) : null,
    issuer: c.issuer.common_name ?? c.issuer.organization ?? null,
    subject: c.subject.common_name ?? c.subject.organization ?? null,
    not_before: isoOrNull(c.not_before),
    not_after: isoOrNull(c.not_after),
    sans: uniqSorted(c.san.map(norm)),
    chain_valid: s.chain_valid,
    grade: s.grade,
  };
  return { shown: state, stored: state };
}

function titleOf(html: string): string | null {
  const m = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const raw = m?.[1];
  if (!raw) return null;
  const t = raw
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#0?39;/g, "'")
    .replace(/\s+/g, " ")
    .trim();
  return t === "" ? null : t.slice(0, 200);
}

/** Visible text only; digits masked so timestamps/counters don't read as a change. */
function bodyHash(html: string): string {
  const text = html
    .replace(/<(script|style|noscript)\b[\s\S]*?<\/\1>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&[a-z#0-9]+;/gi, " ")
    .toLowerCase()
    .replace(/\d+/g, "#")
    .replace(/\s+/g, " ")
    .trim();
  return sha256(Buffer.from(text, "utf8").subarray(0, HTTP_HASH_BYTES).toString("utf8"));
}

async function checkHttp(domain: string): Promise<CheckOutcome> {
  const deadline = Date.now() + BASIC_DEADLINE_MS;
  const candidates = [`https://${domain}/`, `http://${domain}/`, `https://www.${domain}/`];
  for (const url of candidates) {
    const remaining = deadline - Date.now();
    if (remaining < 300) break;
    let res;
    try {
      res = await safeFetch(url, {
        headers: { "User-Agent": USER_AGENT, Accept: "text/html,*/*;q=0.5" },
        timeoutMs: remaining,
        maxRedirects: 5,
        maxBytes: HTTP_BODY_BYTES,
      });
      if (!res || typeof res.status !== "number") throw new Error("no response");
    } catch (err) {
      if (err instanceof ValidationError) throw err; // SSRF guard → failed section "blocked"
      continue;
    }
    let final: URL | null = null;
    try {
      final = new URL(res.finalUrl);
    } catch {
      /* keep null */
    }
    const html = /html|xml|text/i.test(res.contentType) || res.contentType === "" ? res.text : "";
    const state: State = {
      reachable: true,
      status: res.status,
      final_host: final ? final.hostname.toLowerCase() : null,
      final_scheme: final ? final.protocol.replace(":", "") : null,
      server: res.headers.get("server"),
      title: titleOf(html),
      body_hash: bodyHash(html),
    };
    return { shown: state, stored: state };
  }
  const down: State = { reachable: false, status: null, final_host: null, final_scheme: null, server: null, title: null, body_hash: null };
  return { shown: down, stored: down };
}

async function checkWhois(domain: string): Promise<CheckOutcome> {
  try {
    const w = await runWhoisRdap(domain);
    const state: State = {
      registered: true,
      registrar: w.registrar ?? null,
      created: isoOrNull(w.created_at),
      expires: isoOrNull(w.expires_at),
      updated: isoOrNull(w.updated_at),
      nameservers: uniqSorted(w.name_servers.map(norm)),
      status: uniqSorted(w.status.map((s) => s.trim().toLowerCase())),
    };
    return { shown: state, stored: state };
  } catch (err) {
    // RDAP answers 404 for a name that is not registered — a valid baseline fact.
    if (err instanceof Error && /\b404\b|not found/i.test(err.message) && !/no rdap server/i.test(err.message)) {
      const state: State = {
        registered: false,
        registrar: null,
        created: null,
        expires: null,
        updated: null,
        nameservers: [],
        status: [],
      };
      return { shown: state, stored: state };
    }
    throw err;
  }
}

async function checkCt(domain: string): Promise<CheckOutcome> {
  const ct = await runCertTransparency(domain, { includeSubdomains: true, limit: CT_LIMIT });
  const certs = [...ct.certs]
    .sort((a, b) => (Date.parse(b.not_before) || 0) - (Date.parse(a.not_before) || 0))
    .slice(0, CT_LIMIT);
  const idOf = (c: (typeof certs)[number]): string =>
    c.id ? String(c.id) : `${norm(c.common_name)}|${c.not_before}|${norm(c.issuer)}`;
  const namesOf = (c: (typeof certs)[number]): string[] =>
    uniqSorted([c.common_name, ...(c.sans ?? [])].map(norm));
  const allNames = uniqSorted(certs.flatMap(namesOf));
  const latest = certs.reduce((m, c) => Math.max(m, Date.parse(c.not_before) || 0), 0);
  const stored: State = {
    cert_ids: certs.map(idOf).sort(),
    cert_count: certs.length,
    names: allNames.slice(0, CT_NAMES_STORED_MAX),
    issuers: uniqSorted(certs.map((c) => c.issuer)),
    latest_not_before: latest > 0 ? new Date(latest).toISOString().replace(/\.000Z$/, "Z") : null,
  };
  const shown: State = {
    cert_count: certs.length,
    names: allNames.slice(0, CT_NAMES_SHOWN_MAX),
    names_count: allNames.length,
    issuers: stored.issuers,
  };
  // Certificates by id so diff time can describe the new ones.
  const detail = certs.map((c) => ({ id: idOf(c), issuer: c.issuer, not_before: c.not_before, names: namesOf(c).slice(0, 10) }));
  return { shown, stored, newCerts: detail };
}

async function checkTyposquat(domain: string): Promise<CheckOutcome> {
  const t = await runTyposquat(domain, TYPOSQUAT_LIMIT);
  const state: State = {
    registered_lookalikes: uniqSorted(t.registered_lookalikes.map((v: { domain: string }) => norm(v.domain))),
  };
  return { shown: state, stored: state };
}

const RUNNERS: Record<CheckName, { run: (d: string) => Promise<CheckOutcome>; deadlineMs: number }> = {
  dns: { run: checkDns, deadlineMs: BASIC_DEADLINE_MS },
  email: { run: checkEmail, deadlineMs: BASIC_DEADLINE_MS },
  tls: { run: checkTls, deadlineMs: SSL_DEADLINE_MS },
  http: { run: checkHttp, deadlineMs: BASIC_DEADLINE_MS + 500 },
  whois: { run: checkWhois, deadlineMs: timeouts.whoisRdap },
  ct: { run: checkCt, deadlineMs: timeouts.certTransparency },
  typosquat: { run: checkTyposquat, deadlineMs: timeouts.typosquat },
};

// --- Diff ---

const SET_FIELDS = new Set([
  "a", "aaaa", "ns", "mx", "txt", "www_a", "dkim_selectors_found", "sans", "nameservers", "status", "registered_lookalikes", "issuers",
]);

function diffStates(prev: State, now: State, skip: Set<string> = new Set()): Change[] {
  const out: Change[] = [];
  for (const field of Object.keys(now)) {
    if (skip.has(field)) continue;
    const b = prev[field];
    const a = now[field];
    if (SET_FIELDS.has(field) || Array.isArray(a)) {
      const bb = arr(b);
      const aa = arr(a);
      if (!sameSet(bb, aa)) {
        const d = setDelta(bb, aa);
        out.push({ field, before: d.removed.slice(0, LIST_CAP), after: d.added.slice(0, LIST_CAP) });
      }
    } else if ((b ?? null) !== (a ?? null)) {
      out.push({ field, before: b ?? null, after: a ?? null });
    }
  }
  return out;
}

const SEVERITY_ORDER: Severity[] = ["critical", "warning", "info"];

// --- Alerts ---

class AlertBag {
  readonly items: Alert[] = [];
  private readonly seen = new Set<string>();
  add(code: string, detail: string, extra: Partial<Alert> = {}): void {
    if (this.seen.has(code)) return;
    this.seen.add(code);
    this.items.push({ code, severity: SEVERITY[code] ?? "warning", detail, ...extra });
  }
}

function expiryAlerts(bag: AlertBag, kind: "cert" | "domain", iso: unknown): void {
  const d = daysUntil(iso);
  if (d === null) return;
  const state = { state: true as const };
  if (d < 0) bag.add(`${kind}_expired`, `${kind === "cert" ? "TLS certificate" : "domain registration"} expired ${-d} day(s) ago (${String(iso).slice(0, 10)})`, state);
  else if (d <= 7) bag.add(`${kind}_expiring_7d`, `expires in ${d} day(s) (${String(iso).slice(0, 10)})`, state);
  else if (d <= 30) bag.add(`${kind}_expiring_30d`, `expires in ${d} day(s) (${String(iso).slice(0, 10)})`, state);
}

const POLICY_RANK: Record<string, number> = { none: 0, quarantine: 1, reject: 2 };

function changeAlerts(
  bag: AlertBag,
  check: CheckName,
  prev: State,
  now: State,
  outcome: CheckOutcome,
): void {
  const list = (xs: string[]): string => xs.slice(0, 5).join(", ") + (xs.length > 5 ? ", …" : "");
  if (check === "dns") {
    if (prev.exists === false && now.exists === true) bag.add("domain_now_resolves", "domain did not exist in DNS before and does now");
    if (prev.exists === true && now.exists === false) bag.add("domain_stopped_resolving", "domain existed in DNS before and no longer does");
    if (!sameSet(arr(prev.ns), arr(now.ns))) {
      const d = setDelta(arr(prev.ns), arr(now.ns));
      bag.add("ns_changed", `nameservers changed: removed ${list(d.removed) || "none"}; added ${list(d.added) || "none"}`);
    }
    if (!sameSet(arr(prev.a), arr(now.a))) {
      const ov = overlap(arr(prev.a), arr(now.a));
      if (ov >= 0.5) bag.add("a_record_rotated", `A records rotated (${Math.round(ov * 100)}% overlap)`);
      else bag.add("a_record_changed", `A records changed: ${list(arr(prev.a)) || "none"} → ${list(arr(now.a)) || "none"}`);
    }
    if (!sameSet(arr(prev.aaaa), arr(now.aaaa))) bag.add("aaaa_record_changed", `AAAA records changed: ${list(arr(prev.aaaa)) || "none"} → ${list(arr(now.aaaa)) || "none"}`);
    if (!sameSet(arr(prev.mx), arr(now.mx))) bag.add("mx_changed", `MX records changed: ${list(arr(prev.mx)) || "none"} → ${list(arr(now.mx)) || "none"}`);
    if ((prev.cname ?? null) !== (now.cname ?? null)) bag.add("cname_changed", `apex CNAME changed: ${prev.cname ?? "none"} → ${now.cname ?? "none"}`);
    const wwwAChanged = !sameSet(arr(prev.www_a), arr(now.www_a)) && overlap(arr(prev.www_a), arr(now.www_a)) < 0.5;
    if ((prev.www_cname ?? null) !== (now.www_cname ?? null) || wwwAChanged) {
      bag.add("www_target_changed", `www target changed: ${str(prev.www_cname) ?? (list(arr(prev.www_a)) || "none")} → ${str(now.www_cname) ?? (list(arr(now.www_a)) || "none")}`);
    }
  } else if (check === "email") {
    for (const [field, code] of [["spf", "spf"], ["dmarc", "dmarc"]] as const) {
      const b = str(prev[field]);
      const a = str(now[field]);
      if (b && !a) bag.add(`${code}_removed`, `${field.toUpperCase()} record was removed`);
      else if (b !== a) bag.add(`${code}_changed`, `${field.toUpperCase()} record changed`);
    }
    const pb = str(prev.dmarc_policy);
    const pa = str(now.dmarc_policy);
    if (pb && pa && pb !== pa) {
      if (POLICY_RANK[pa] < POLICY_RANK[pb]) bag.add("dmarc_policy_weakened", `DMARC policy weakened: ${pb} → ${pa}`);
      else bag.add("dmarc_policy_strengthened", `DMARC policy strengthened: ${pb} → ${pa}`);
    }
  } else if (check === "tls") {
    if (prev.handshake_ok === true && now.handshake_ok === false) {
      bag.add("tls_handshake_failed", "TLS on port 443 worked at the previous check and now fails");
    }
    if (prev.handshake_ok === true && now.handshake_ok === true) {
      const sameIssuer = (prev.issuer ?? null) === (now.issuer ?? null);
      const later = (Date.parse(String(now.not_after)) || 0) > (Date.parse(String(prev.not_after)) || 0);
      if ((prev.fingerprint ?? null) !== (now.fingerprint ?? null) && sameIssuer && later) {
        bag.add("cert_renewed", `same issuer, expiry moved from ${String(prev.not_after).slice(0, 10)} to ${String(now.not_after).slice(0, 10)}`);
      }
      if (!sameIssuer) bag.add("cert_issuer_changed", `certificate issuer changed: ${prev.issuer ?? "none"} → ${now.issuer ?? "none"}`);
      if (!sameSet(arr(prev.sans), arr(now.sans))) bag.add("cert_sans_changed", "certificate names (SANs) changed");
    }
  } else if (check === "http") {
    const wasUp = prev.reachable === true && Number(prev.status) < 500;
    const nowUp = now.reachable === true && Number(now.status) < 500;
    if (wasUp && !nowUp) {
      bag.add("http_down", now.reachable === true ? `site now answers HTTP ${now.status}` : "site was reachable and no longer is");
    }
    if (prev.reachable === true && now.reachable === true) {
      if (prev.status !== now.status && !(wasUp && !nowUp)) bag.add("http_status_changed", `HTTP status changed: ${prev.status} → ${now.status}`);
      if ((prev.final_host ?? null) !== (now.final_host ?? null)) bag.add("redirect_host_changed", `final host changed: ${prev.final_host ?? "none"} → ${now.final_host ?? "none"}`);
      if ((prev.title ?? null) !== (now.title ?? null)) bag.add("title_changed", `page title changed: "${prev.title ?? ""}" → "${now.title ?? ""}"`);
    }
  } else if (check === "whois") {
    if (prev.registered === false && now.registered === true) bag.add("domain_registered", "domain was unregistered at the previous check and is registered now");
    if (prev.registered === true && now.registered === false) bag.add("domain_dropped", "domain was registered at the previous check and is not registered now");
    if (prev.registered === true && now.registered === true) {
      if ((prev.registrar ?? null) !== (now.registrar ?? null)) bag.add("registrar_changed", `registrar changed: ${prev.registrar ?? "none"} → ${now.registrar ?? "none"}`);
      if (!sameSet(arr(prev.nameservers), arr(now.nameservers))) bag.add("whois_nameservers_changed", "registry nameservers changed");
      if (!sameSet(arr(prev.status), arr(now.status))) bag.add("domain_status_changed", `EPP status changed: ${list(arr(prev.status)) || "none"} → ${list(arr(now.status)) || "none"}`);
    }
  } else if (check === "ct") {
    const storedIds = new Set(arr(prev.cert_ids));
    const latest = Date.parse(String(prev.latest_not_before)) || 0;
    // Only certificates issued after the stored window count as new: a CT provider
    // flapping between crt.sh (500) and certspotter (~100) must not look like issuance.
    const fresh = (outcome.newCerts ?? []).filter(
      (c) => !storedIds.has(c.id) && (Date.parse(c.not_before) || 0) >= latest - CT_NEW_MARGIN_MS,
    );
    if (fresh.length > 0) {
      bag.add("new_ct_certificate", `${fresh.length} new certificate${fresh.length === 1 ? "" : "s"}`, {
        certs: fresh.slice(0, LIST_CAP).map((c) => ({ issuer: c.issuer, not_before: c.not_before, names: c.names })),
      });
      const known = new Set(arr(prev.names));
      const newNames = uniqSorted(fresh.flatMap((c) => c.names)).filter((n) => !known.has(n));
      if (newNames.length > 0) bag.add("new_name_in_ct", `${newNames.length} name(s) never seen in CT before: ${list(newNames)}`);
    }
  } else if (check === "typosquat") {
    const added = setDelta(arr(prev.registered_lookalikes), arr(now.registered_lookalikes)).added;
    if (added.length > 0) bag.add("new_lookalike_registered", `${added.length} new look-alike domain(s) registered`, { domains: added.slice(0, LIST_CAP) });
  }
}

/** CT changes are reported from the filtered "new" view, not raw window churn. */
function ctChanges(prev: State, now: State, alerts: Alert[]): Change[] {
  const out: Change[] = [];
  const nc = alerts.find((a) => a.code === "new_ct_certificate");
  if (!nc) return out;
  const storedIds = new Set(arr(prev.cert_ids));
  const added = arr(now.cert_ids).filter((id) => !storedIds.has(id));
  out.push({ field: "cert_ids", before: [], after: added.slice(0, LIST_CAP) });
  const newNames = setDelta(arr(prev.names), arr(now.names)).added;
  const nn = alerts.find((a) => a.code === "new_name_in_ct");
  if (nn && newNames.length > 0) out.push({ field: "names", before: [], after: newNames.slice(0, LIST_CAP) });
  const iss = setDelta(arr(prev.issuers), arr(now.issuers)).added;
  if (iss.length > 0) out.push({ field: "issuers", before: [], after: iss.slice(0, LIST_CAP) });
  return out;
}

function summarise(opts: {
  mode: "baseline" | "stateless" | "unavailable" | "diff";
  changedChecks: number;
  checksCount: number;
  alerts: Alert[];
}): string {
  const { mode, changedChecks, checksCount, alerts } = opts;
  const codes = (xs: Alert[]): string => xs.slice(0, 5).map((a) => a.code).join(", ") + (xs.length > 5 ? ", …" : "");
  const n = alerts.length;
  const tail = n > 0 ? `; ${n} alert${n === 1 ? "" : "s"}: ${codes(alerts)}` : "";
  if (mode === "stateless") return `baseline only — nothing stored (pass watch_id to compare checks)${tail}`;
  if (mode === "baseline") return `baseline stored${tail}`;
  if (mode === "unavailable") return `fetched; watch state unavailable, so no comparison was possible${tail}`;
  if (changedChecks === 0) return `no changes (checks: ${checksCount})${tail}`;
  const noun = `${changedChecks} change${changedChecks === 1 ? "" : "s"}`;
  if (n === 0) return noun;
  const top = SEVERITY_ORDER.find((s) => alerts.some((a) => a.severity === s))!;
  const topAlerts = alerts.filter((a) => a.severity === top);
  return `${noun}, ${topAlerts.length} ${top} alert${topAlerts.length === 1 ? "" : "s"}: ${codes(topAlerts)}`;
}

function parseStored(rec: WatchRecord | null): Partial<Record<CheckName, State>> | null {
  if (!rec) return null;
  try {
    const v = JSON.parse(rec.snapshot);
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Partial<Record<CheckName, State>>) : null;
  } catch {
    return null;
  }
}

// --- Route handler ---

domainWatchRouter.get("/domain/watch", async (req: Request, res: Response) => {
  try {
    const rawDomain = pickRequestParam(req, DOMAIN_ALIASES);
    if (!rawDomain) {
      res.status(400).json({ error: INSTRUCTIVE_DOMAIN_400 });
      return;
    }
    const domain = validateDomain(rawDomain);
    const watchId = validateWatchId(pickRequestParam(req, WATCH_ID_ALIASES));
    const checks = parseChecks(req.query.checks);
    const reset = parseBool(req.query.reset, "reset");

    const findings: Finding[] = [];
    const ns = resolveWatchNamespace(req, watchId);
    const nsHash = ns.namespace ? namespaceHash(ns.namespace) : null;
    const key = ns.namespace ? watchKey("domain", ns.namespace, domain) : null;
    if (!ns.namespace) {
      findings.push({
        rule: "no_watch_namespace",
        detail: "no payer wallet and no watch_id — nothing is stored; pass watch_id=<your-job-id> so checks can be compared",
      });
    }
    if (key && store.describe().startsWith("memory")) {
      findings.push({ rule: "state_volatile", detail: "watch state is held in memory and is lost on restart" });
    }

    // --- Load previous state (store errors never fail the request) ---
    let existing: WatchRecord | null = null;
    let stateOk = true;
    if (key) {
      try {
        existing = await store.get(key);
      } catch (err) {
        stateOk = false;
        console.error("domain-watch store.get failed:", (err as Error)?.message);
        findings.push({ rule: "state_unavailable", detail: "watch state could not be read; changed is null for this call" });
      }
    }
    const previousRec = existing && !reset ? existing : null;
    const prevStates = parseStored(previousRec);
    const previous = previousRec && prevStates ? previousRec : null;

    if (key && nsHash && stateOk && !existing) {
      let n = 0;
      try {
        n = await store.countTargets(nsHash, "domain");
      } catch {
        n = 0;
      }
      if (n >= WATCH_LIMITS.maxTargetsPerNamespace) {
        res.status(400).json({
          error: `This namespace already watches ${WATCH_LIMITS.maxTargetsPerNamespace} domains — use another watch_id. You were not charged.`,
          code: "WATCH_LIMIT",
        });
        return;
      }
    }

    // --- Run the checks concurrently, each under its own deadline ---
    const wall = timeouts.domainWatch;
    const settled = await Promise.allSettled(
      checks.map((c) => withTimeout(RUNNERS[c].run(domain), Math.min(RUNNERS[c].deadlineMs, wall))),
    );

    const fetchedAt = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const okCount = settled.filter((s) => s.status === "fulfilled").length;

    if (okCount === 0) {
      const failures: Record<string, SectionFailure> = {};
      checks.forEach((c, i) => {
        failures[c] = classifySectionFailure((settled[i] as PromiseRejectedResult).reason);
      });
      const lastKnown = existing
        ? {
            fetched_at: existing.fetched_at,
            checks: existing.checks,
            summary: typeof existing.meta.summary === "string" ? existing.meta.summary : null,
          }
        : null;
      res.status(502).json({
        error: `Every requested check failed for ${domain}. You were not charged.`,
        code: "ALL_CHECKS_FAILED",
        domain,
        failures,
        last_known: lastKnown,
      });
      return;
    }

    // --- Compare ---
    const shownState: Record<string, State> = {};
    const mergedStored: Record<string, State> = { ...(prevStates ?? {}) } as Record<string, State>;
    const bag = new AlertBag();
    const changes: Record<string, Change[]> = {};
    const baseline = stateOk && !previous;
    const comparing = stateOk && previous !== null;

    checks.forEach((c, i) => {
      const s = settled[i];
      if (s.status === "rejected") {
        const f = classifySectionFailure(s.reason);
        // checkSsrf throws ValidationError for BOTH a private/reserved target (policy →
        // "blocked") and a hostname that does not resolve (→ "dns_unresolvable", which
        // classifySectionFailure already recognises) — only the former is a block.
        const blocked =
          s.reason instanceof ValidationError && f.error !== "dns_unresolvable"
            ? sectionFailure("blocked", s.reason.message)
            : f;
        shownState[c] = { ...blocked };
        findings.push({ rule: `section_failed:${c}`, detail: `${blocked.error} — ${blocked.detail}` });
        return;
      }
      const outcome = s.value;
      shownState[c] = { available: true, ...outcome.shown };
      const prev = prevStates?.[c];

      // TLS that worked before and fails now: report it, keep the last good state.
      const keepPrevTls = c === "tls" && prev?.handshake_ok === true && outcome.stored.handshake_ok === false;
      mergedStored[c] = keepPrevTls ? (prev as State) : outcome.stored;

      // Expiry alerts are states: every call, baseline included.
      if (c === "tls" && outcome.stored.handshake_ok === true) expiryAlerts(bag, "cert", outcome.stored.not_after);
      if (c === "whois" && outcome.stored.registered === true) expiryAlerts(bag, "domain", outcome.stored.expires);
      if (c === "whois") {
        const hold = arr(outcome.stored.status).find((st) => /clienthold|serverhold|pendingdelete/.test(st.replace(/[^a-z]/g, "")));
        if (hold) bag.add("domain_on_hold", `registry status "${hold}" is set`, { state: true });
      }

      if (!comparing) return;
      if (!prev) {
        findings.push({ rule: "check_baselined", detail: `${c} had no stored state; baselined on this call` });
        return;
      }
      changeAlerts(bag, c, prev, outcome.stored, outcome);
      const skip = new Set<string>(c === "ct" ? ["cert_ids", "cert_count", "names", "issuers", "latest_not_before"] : []);
      const ch = c === "ct" ? ctChanges(prev, outcome.stored, bag.items) : diffStates(prev, outcome.stored, skip);
      if (ch.length > 0) changes[c] = ch;
    });

    const alerts = bag.items;
    const changed: boolean | null = comparing ? Object.keys(changes).length > 0 : null;

    // --- Persist ---
    let snapshot = JSON.stringify(mergedStored);
    if (Buffer.byteLength(snapshot, "utf8") > WATCH_LIMITS.maxSnapshotBytes) {
      const ctState = mergedStored.ct;
      if (ctState) {
        mergedStored.ct = { ...ctState, names: arr(ctState.names).slice(0, 200) };
        snapshot = JSON.stringify(mergedStored);
      }
      findings.push({ rule: "snapshot_truncated", detail: "stored CT names were cut to fit the snapshot cap; new_name_in_ct may over-report" });
    }
    const contentHash = sha256(snapshot);

    let checksCount = previous ? previous.checks + 1 : 1;
    let firstSeen: string | null = previous ? previous.first_seen : fetchedAt;
    const mode: "baseline" | "stateless" | "unavailable" | "diff" = !key ? "stateless" : !stateOk ? "unavailable" : baseline ? "baseline" : "diff";
    const summary = summarise({ mode, changedChecks: Object.keys(changes).length, checksCount, alerts });

    if (key && nsHash && stateOk) {
      try {
        if (previous && previous.content_hash === contentHash) {
          await store.touch(key, fetchedAt);
        } else {
          await store.put({
            key,
            kind: "domain",
            namespace_hash: nsHash,
            target: domain,
            content_hash: contentHash,
            snapshot,
            meta: { summary, checks_run: checks },
            fetched_at: fetchedAt,
            ...(previous ? {} : { checks: 1, first_seen: fetchedAt }),
          });
        }
      } catch (err) {
        console.error("domain-watch store write failed:", (err as Error)?.message);
        findings.push({ rule: "state_unavailable", detail: "watch state could not be saved; the next call may re-baseline" });
      }
    } else if (!key) {
      checksCount = 1;
      firstSeen = fetchedAt;
    }

    res.json({
      domain,
      watch: {
        namespace_source: ns.source,
        watch_id: watchId ?? null,
        first_seen: firstSeen,
        previous_fetched_at: previous ? previous.fetched_at : null,
        checks: checksCount,
      },
      baseline,
      changed,
      checks_run: checks,
      state: shownState,
      changes,
      alerts,
      summary,
      fetched_at: fetchedAt,
      ...(baseline ? { notes: BASELINE_NOTE } : {}),
      findings,
    });
  } catch (err) {
    if (err instanceof ValidationError) {
      res.status(400).json({ error: err.message });
      return;
    }
    console.error("Domain watch error:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});
