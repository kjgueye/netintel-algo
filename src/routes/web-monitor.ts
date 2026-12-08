import { Router, type Request, type Response } from "express";
import { createHash } from "node:crypto";
import { validateUrl, ValidationError } from "../utils/validators.js";
import { describeFetchFailure } from "../utils/fetch-failure.js";
import { pickField, pickRequestParam } from "../utils/field-aliases.js";
import { timeouts } from "../config.js";
import { FetchProblem, isTimeoutError } from "../utils/safe-fetch.js";
import { isBotChallenge } from "../utils/source-usability.js";
import { htmlToMarkdown } from "./web-extract.js";
import { callerKeyFor, pacedFetch, pacingFindings, rateLimitedBody, type PacedFetchOk } from "../utils/source-pacing.js";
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

export const webMonitorRouter = Router();

// /web/monitor — "has this page changed since my last check?" in one paid call.
// Fetch through safeFetch, normalise (readable text / canonical JSON / raw text),
// hash, compare with the snapshot stored for (caller namespace, URL), answer
// `changed` + a multiset line diff. The unchanged answer is tiny on purpose.
// Contract and billing rules: WATCH-BATCH-HANDOFF.md.
//
// Billing: the target answering — even 404/5xx — IS the answer (200 billed, a
// page going down is what a monitor reports). Our own failures to reach it
// (DNS/TLS/timeout/oversize), SSRF, bot walls and bad input are uncharged.
//
// The diff is a MULTISET of lines: a page that only re-orders its items reads
// as unchanged.

// --- Interfaces ---

interface Finding {
  rule: string;
  detail: string;
}

type Mode = "auto" | "text" | "json" | "raw" | "hash";
type EffectiveMode = Exclude<Mode, "auto">;
type IncludeContent = "on_change" | "always" | "never";

// --- Constants ---

const URL_ALIASES = ["url", "target", "page", "link"];
const WATCH_ID_ALIASES = ["watch_id", "watch", "job_id", "cursor"];
const MODES: Mode[] = ["auto", "text", "json", "raw", "hash"];
const INCLUDE_VALUES: IncludeContent[] = ["on_change", "always", "never"];
const DEFAULT_MAX_CHARS = 20_000;
const MAX_MAX_CHARS = 100_000;
const MAX_BYTES = 2_000_000;
const MAX_REDIRECTS = 5;
const DIFF_MAX_LINES = 200;
const DIFF_MAX_LINE_CHARS = 500;

// Same single request identity as /web/fetch.
const USER_AGENT =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
const ACCEPT = "application/json, text/*;q=0.9, */*;q=0.5";

const INSTRUCTIVE_URL_400 =
  'url is required — pass an absolute http(s) URL via ?url=https://example.com/page&watch_id=my-job (GET) ' +
  'or a JSON body {"url":"https://example.com/page","watch_id":"my-job"} (POST). Also accepted: target, page, link. ' +
  "First call stores the baseline; repeat with the same watch_id to learn what changed.";

const BASELINE_NOTE =
  "Baseline stored. Call again with the same watch_id (e.g. from a cron) to get changed true/false and a line diff. " +
  "Lines are compared as a set with multiplicity, so re-ordering alone is not reported as a change.";

const BINARY_MEDIA_PREFIXES = ["image/", "audio/", "video/", "font/"];

// --- Store (swappable for tests) ---

let store: WatchStore = createWatchStore();
console.log(`Watch-store storage (web-monitor): ${store.describe()}`);

/** Test hook: inject an in-memory (or throwing) store. */
export function __setWatchStore(s: WatchStore): void {
  store = s;
}

// --- Helpers ---

const sha256 = (data: string | Buffer): string => createHash("sha256").update(data).digest("hex");

function param(req: Request, keys: string[]): unknown {
  const body = req.body && typeof req.body === "object" ? (req.body as Record<string, unknown>) : {};
  const query = req.query && typeof req.query === "object" ? (req.query as Record<string, unknown>) : {};
  return pickField({ ...body, ...query }, keys);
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

function parseMediaType(header: string): { mediaType: string | null; charset: string | null } {
  const [type, ...params] = header.split(";");
  const mediaType = type.trim().toLowerCase() || null;
  let charset: string | null = null;
  for (const p of params) {
    const [k, v] = p.split("=");
    if (k && v && k.trim().toLowerCase() === "charset") {
      charset = v.trim().replace(/^["']|["']$/g, "").toLowerCase() || null;
    }
  }
  return { mediaType, charset };
}

function isBinary(mediaType: string | null, bytes: Buffer): boolean {
  if (mediaType && BINARY_MEDIA_PREFIXES.some((p) => mediaType.startsWith(p))) return true;
  const end = Math.min(bytes.length, 8192);
  for (let i = 0; i < end; i++) if (bytes[i] === 0) return true;
  return false;
}

function decodeBody(bytes: Buffer, charset: string | null): string {
  let dec: TextDecoder;
  try {
    dec = new TextDecoder(charset || "utf-8");
  } catch {
    dec = new TextDecoder("utf-8");
  }
  const text = dec.decode(bytes);
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

function autoMode(mediaType: string | null): EffectiveMode {
  if (!mediaType) return "hash";
  if (mediaType === "text/html" || mediaType === "application/xhtml+xml" || mediaType.startsWith("application/xhtml")) {
    return "text";
  }
  if (mediaType === "application/json" || mediaType.endsWith("+json")) return "json";
  if (
    mediaType.startsWith("text/") ||
    mediaType === "application/xml" ||
    mediaType === "application/rss+xml" ||
    mediaType === "application/atom+xml"
  ) {
    return "raw";
  }
  return "hash";
}

function toLines(text: string): string[] {
  return text
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l !== "");
}

function normaliseRaw(text: string): string {
  return toLines(text).join("\n");
}

function normaliseHtml(html: string, finalUrl: string): string {
  const md = htmlToMarkdown(html, finalUrl)
    .replace(/!\[[^\]]*\]\([^)]*\)/g, "") // images
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1"); // links → label (tracking params churn)
  return md
    .split("\n")
    .map((l) => l.replace(/\s+/g, " ").trim())
    .filter((l) => l !== "")
    .join("\n");
}

function sortKeys(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(v as object).sort()) out[k] = sortKeys((v as Record<string, unknown>)[k]);
    return out;
  }
  return v;
}

/** Keys sorted recursively, 2-space indent, one scalar per line. Separator commas are
 *  dropped so adding a trailing key does not also "change" its neighbour's line. */
function canonicalJson(text: string): string | null {
  try {
    const parsed = JSON.parse(text);
    const out = JSON.stringify(sortKeys(parsed), null, 2);
    return out === undefined ? null : out.replace(/,$/gm, "");
  } catch {
    return null;
  }
}

function getTitle(html: string): string | null {
  const m = html.match(/<title[^>]*>([^<]*)<\/title>/i);
  const raw = m?.[1]?.trim();
  if (!raw) return null;
  return (
    raw
      .replace(/&amp;/g, "&")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&#0?39;/g, "'")
      .replace(/\s+/g, " ")
      .trim() || null
  );
}

function capBytes(s: string, cap: number): { text: string; truncated: boolean } {
  if (Buffer.byteLength(s, "utf8") <= cap) return { text: s, truncated: false };
  let cut = Buffer.from(s, "utf8").subarray(0, cap).toString("utf8");
  cut = cut.replace(/�+$/, "");
  const nl = cut.lastIndexOf("\n");
  return { text: nl > 0 ? cut.slice(0, nl) : cut, truncated: true };
}

interface Diff {
  added: string[];
  removed: string[];
  added_count: number;
  removed_count: number;
  truncated: boolean;
}

function multisetDiff(oldLines: string[], newLines: string[]): Diff {
  const oldCounts = new Map<string, number>();
  for (const l of oldLines) oldCounts.set(l, (oldCounts.get(l) ?? 0) + 1);
  const added: string[] = [];
  const unmatched = new Map(oldCounts);
  for (const l of newLines) {
    const n = unmatched.get(l) ?? 0;
    if (n > 0) unmatched.set(l, n - 1);
    else added.push(l);
  }
  const newCounts = new Map<string, number>();
  for (const l of newLines) newCounts.set(l, (newCounts.get(l) ?? 0) + 1);
  const removed: string[] = [];
  for (const l of oldLines) {
    const n = newCounts.get(l) ?? 0;
    if (n > 0) newCounts.set(l, n - 1);
    else removed.push(l);
  }
  let truncated = added.length > DIFF_MAX_LINES || removed.length > DIFF_MAX_LINES;
  const clip = (arr: string[]): string[] =>
    arr.slice(0, DIFF_MAX_LINES).map((l) => {
      if (l.length > DIFF_MAX_LINE_CHARS) {
        truncated = true;
        return l.slice(0, DIFF_MAX_LINE_CHARS);
      }
      return l;
    });
  const a = clip(added);
  const r = clip(removed);
  return { added: a, removed: r, added_count: added.length, removed_count: removed.length, truncated };
}

function lastKnown(rec: WatchRecord | null): { content_hash: string; fetched_at: string; checks: number } | null {
  return rec ? { content_hash: rec.content_hash, fetched_at: rec.fetched_at, checks: rec.checks } : null;
}

function hostOf(u: string): string | null {
  try {
    return new URL(u).host;
  } catch {
    return null;
  }
}

function clampContent(text: string, maxChars: number): { content: string; truncated: boolean } {
  return text.length > maxChars ? { content: text.slice(0, maxChars), truncated: true } : { content: text, truncated: false };
}

// --- Route handler (shared by GET and POST) ---

async function handleWebMonitor(req: Request, res: Response): Promise<void> {
  try {
    const rawUrl = pickRequestParam(req, URL_ALIASES);
    if (!rawUrl) {
      res.status(400).json({ error: INSTRUCTIVE_URL_400 });
      return;
    }
    const parsed = validateUrl(rawUrl);
    parsed.hash = "";
    const target = parsed.href;

    const watchId = validateWatchId(param(req, WATCH_ID_ALIASES));

    const modeRaw = param(req, ["mode"]);
    const mode = (typeof modeRaw === "string" ? modeRaw.trim().toLowerCase() : modeRaw ?? "auto") as Mode;
    if (!MODES.includes(mode)) {
      throw new ValidationError(`mode must be one of ${MODES.join(", ")}`);
    }
    const includeRaw = param(req, ["include_content"]);
    const include = (typeof includeRaw === "string" ? includeRaw.trim().toLowerCase() : includeRaw ?? "on_change") as IncludeContent;
    if (!INCLUDE_VALUES.includes(include)) {
      throw new ValidationError(`include_content must be one of ${INCLUDE_VALUES.join(", ")}`);
    }
    const maxCharsRaw = param(req, ["max_chars"]);
    let maxChars = DEFAULT_MAX_CHARS;
    if (maxCharsRaw !== undefined) {
      const n = typeof maxCharsRaw === "number" ? maxCharsRaw : typeof maxCharsRaw === "string" && maxCharsRaw.trim() !== "" ? Number(maxCharsRaw) : NaN;
      if (!Number.isFinite(n) || n < 1) {
        throw new ValidationError(`max_chars must be a positive integer (default ${DEFAULT_MAX_CHARS}, max ${MAX_MAX_CHARS})`);
      }
      maxChars = Math.min(Math.floor(n), MAX_MAX_CHARS);
    }
    const ignoreNumbers = parseBool(param(req, ["ignore_numbers"]), "ignore_numbers");
    const reset = parseBool(param(req, ["reset"]), "reset");

    const findings: Finding[] = [];
    const ns = resolveWatchNamespace(req, watchId);
    const nsHash = ns.namespace ? namespaceHash(ns.namespace) : null;
    const key = ns.namespace ? watchKey("web", ns.namespace, target) : null;
    if (!ns.namespace) {
      findings.push({
        rule: "no_watch_namespace",
        detail: "no payer wallet and no watch_id — nothing is stored; pass watch_id=<your-job-id> so checks can be compared",
      });
    }
    const volatile = store.describe().startsWith("memory");
    if (key && volatile) {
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
        console.error("web-monitor store.get failed:", (err as Error)?.message);
        findings.push({ rule: "state_unavailable", detail: "watch state could not be read; changed is null for this call" });
      }
    }

    const optsSig = `${mode}|${ignoreNumbers ? 1 : 0}`;
    let previous: WatchRecord | null = existing && !reset ? existing : null;
    if (previous && previous.meta.opts !== optsSig) {
      findings.push({
        rule: "options_changed_rebaselined",
        detail: "mode/ignore_numbers differ from the stored baseline, so this call re-baselined",
      });
      previous = null;
    }

    if (key && nsHash && stateOk && !existing) {
      let n = 0;
      try {
        n = await store.countTargets(nsHash, "web");
      } catch {
        n = 0;
      }
      if (n >= WATCH_LIMITS.maxTargetsPerNamespace) {
        res.status(400).json({
          error: `This namespace already watches ${WATCH_LIMITS.maxTargetsPerNamespace} web targets — use another watch_id. You were not charged.`,
          code: "WATCH_LIMIT",
        });
        return;
      }
    }

    // --- Fetch ---
    const headers: Record<string, string> = { "User-Agent": USER_AGENT, Accept: ACCEPT };
    if (previous) {
      if (typeof previous.meta.etag === "string") headers["If-None-Match"] = previous.meta.etag;
      if (typeof previous.meta.last_modified === "string") headers["If-Modified-Since"] = previous.meta.last_modified;
    }

    // Pacing and egress failover for per-IP rate-limited sources. No body cache:
    // a monitor must see the live page, and conditional GET already saves the bytes.
    let result: PacedFetchOk;
    try {
      const outcome = await pacedFetch(parsed, {
        caller: callerKeyFor(req),
        headers,
        timeoutMs: timeouts.webMonitor,
        maxRedirects: MAX_REDIRECTS,
        maxBytes: MAX_BYTES,
        cache: false,
      });
      if (outcome.kind === "rate_limited") {
        // Not a page change and not an answer: the stored snapshot stays as it is.
        res.set("Retry-After", String(outcome.retryAfterSeconds));
        res.status(429).json({
          ...rateLimitedBody(outcome, target, "Your stored baseline is unchanged."),
          last_known: lastKnown(existing),
        });
        return;
      }
      result = outcome;
      findings.push(...pacingFindings(outcome));
    } catch (err) {
      const lk = lastKnown(existing);
      if (err instanceof ValidationError) {
        res.status(422).json({ error: `${err.message}. You were not charged.`, code: "SSRF_BLOCKED", url: target, last_known: lk });
        return;
      }
      if (err instanceof FetchProblem) {
        res.status(err.status).json({ error: err.message, code: err.code, url: target, ...err.extra, last_known: lk });
        return;
      }
      if (isTimeoutError(err)) {
        res.status(504).json({
          error: `The page did not finish responding within ${timeouts.webMonitor} ms. You were not charged.`,
          code: "UPSTREAM_TIMEOUT",
          url: target,
          timeout_ms: timeouts.webMonitor,
          last_known: lk,
        });
        return;
      }
      const failure = describeFetchFailure(err);
      console.error("Web monitor fetch failed:", failure.reason, err);
      res.status(502).json({ ...failure, url: target, last_known: lk });
      return;
    }

    const { status, finalUrl, contentType: ctHeader, bytes, truncated } = result;
    const fetchedAt = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const lk = lastKnown(existing);

    if (status >= 300 && status < 400 && status !== 304) {
      res.status(502).json({
        error: `The page answered HTTP ${status} (redirect) without a Location header — nothing to follow. You were not charged.`,
        code: "UPSTREAM_ERROR",
        url: target,
        upstream_status: status,
        last_known: lk,
      });
      return;
    }
    if (truncated) {
      res.status(502).json({
        error: `The page body exceeds ${MAX_BYTES} bytes, so it cannot be compared reliably. You were not charged.`,
        code: "BODY_TOO_LARGE",
        url: target,
        max_bytes: MAX_BYTES,
        last_known: lk,
      });
      return;
    }

    const watch = (checks: number, firstSeen: string | null, prevFetched: string | null) => ({
      namespace_source: ns.source,
      watch_id: watchId ?? null,
      first_seen: firstSeen,
      previous_fetched_at: prevFetched,
      checks,
    });

    // --- Conditional GET fast path ---
    if (status === 304) {
      if (!previous || !key) {
        res.status(502).json({
          error: "The page answered 304 Not Modified to a request that was not conditional. You were not charged.",
          code: "UPSTREAM_ERROR",
          url: target,
          last_known: lk,
        });
        return;
      }
      try {
        await store.touch(key, fetchedAt);
      } catch (err) {
        console.error("web-monitor store.touch failed:", (err as Error)?.message);
        findings.push({ rule: "state_unavailable", detail: "watch state could not be updated" });
      }
      const checks = previous.checks + 1;
      let content: string | null = null;
      let contentTruncated = false;
      let contentChars: number | null = null;
      if (include === "always") {
        const c = clampContent(previous.snapshot, maxChars);
        content = c.content;
        contentTruncated = c.truncated;
        contentChars = previous.snapshot.length;
      }
      res.json({
        url: target,
        final_url: finalUrl,
        target_status: 304,
        content_type: typeof previous.meta.content_type === "string" ? previous.meta.content_type : null,
        mode: previous.meta.mode ?? null,
        watch: watch(checks, previous.first_seen, previous.fetched_at),
        baseline: false,
        changed: false,
        conditional_304: true,
        content_hash: previous.content_hash,
        previous_hash: previous.content_hash,
        change_pct: null,
        diff: null,
        title: null,
        content,
        content_chars: contentChars,
        content_truncated: contentTruncated,
        alerts: [],
        summary: `unchanged since ${previous.fetched_at} (${checks} checks)`,
        fetched_at: fetchedAt,
        findings,
      });
      return;
    }

    // --- Normalise ---
    const { mediaType, charset } = parseMediaType(ctHeader);
    let effective: EffectiveMode = mode === "auto" ? autoMode(mediaType) : mode;
    if (effective !== "hash" && isBinary(mediaType, bytes)) effective = "hash";

    let text = "";
    let html: string | null = null;
    let snapshot = "";
    let contentHash: string;
    let title: string | null = null;
    let snapshotTruncated = false;

    if (effective === "hash") {
      contentHash = sha256(bytes);
      findings.push({
        rule: "binary_hash_only",
        detail: `${mediaType ?? "unknown content-type"} is compared by the hash of its raw bytes only — no text or diff`,
      });
    } else {
      text = decodeBody(bytes, charset);
      if (effective === "text") {
        html = text;
        title = getTitle(html);
      }

      // A challenge page is not the page: refuse (uncharged) rather than report it as a change.
      if (isBotChallenge(status, title ?? getTitle(text), text.slice(0, 300_000))) {
        res.status(422).json({
          error: `The page blocked automated access (HTTP ${status} — bot challenge/interstitial), so it cannot be monitored from here. You were not charged.`,
          code: "SOURCE_UNUSABLE",
          url: target,
          target_status: status,
          last_known: lk,
        });
        return;
      }

      let normalised: string;
      if (effective === "text") {
        try {
          normalised = normaliseHtml(html as string, finalUrl);
        } catch (err) {
          console.error("web-monitor htmlToMarkdown failed:", (err as Error)?.message);
          normalised = normaliseRaw(text);
          findings.push({ rule: "html_parse_failed", detail: "readable-text extraction failed; compared the raw body instead" });
        }
      } else if (effective === "json") {
        const canon = canonicalJson(text);
        if (canon === null) {
          effective = "raw";
          normalised = normaliseRaw(text);
          findings.push({ rule: "json_parse_failed", detail: "body did not parse as JSON; compared as raw text" });
        } else {
          normalised = canon;
        }
      } else {
        normalised = normaliseRaw(text);
      }
      if (ignoreNumbers) normalised = normalised.replace(/\d+/g, "#");
      contentHash = sha256(normalised);
      const capped = capBytes(normalised, WATCH_LIMITS.maxSnapshotBytes);
      snapshot = capped.text;
      snapshotTruncated = capped.truncated;
      if (snapshotTruncated) {
        findings.push({
          rule: "snapshot_truncated",
          detail: `normalised text exceeds ${WATCH_LIMITS.maxSnapshotBytes} bytes; only the first part is stored, so diffs beyond it are invisible`,
        });
      }
    }

    // --- Compare ---
    const baseline = stateOk && !previous;
    let changed: boolean | null = null;
    let diff: Diff | null = null;
    let changePct: number | null = null;
    const alerts: string[] = [];
    if (status >= 400) alerts.push("target_error_status");

    if (stateOk && previous) {
      changed = previous.content_hash !== contentHash;
      if (changed) {
        if (effective !== "hash") {
          const oldLines = previous.snapshot === "" ? [] : previous.snapshot.split("\n");
          const newLines = snapshot === "" ? [] : snapshot.split("\n");
          diff = multisetDiff(oldLines, newLines);
          changePct = Math.round((1000 * (diff.added_count + diff.removed_count)) / Math.max(oldLines.length, newLines.length, 1)) / 10;
        }
        if (previous.snapshot.length > 0 && snapshot.length < previous.snapshot.length * 0.5) {
          alerts.push("content_shrunk_over_50pct");
        }
      }
      const prevHost = typeof previous.meta.final_host === "string" ? previous.meta.final_host : null;
      const nowHost = hostOf(finalUrl);
      if (prevHost && nowHost && prevHost !== nowHost) alerts.push("redirected_to_new_host");
      if (typeof previous.meta.title === "string" && title && previous.meta.title !== title) alerts.push("title_changed");
    }

    // --- Persist ---
    const respHeaders = result.headers;
    const ok2xx = status >= 200 && status < 300;
    const etag = ok2xx ? respHeaders.get("etag") : null;
    const lastModified = ok2xx ? respHeaders.get("last-modified") : null;
    const meta: Record<string, unknown> = {
      opts: optsSig,
      mode: effective,
      content_type: mediaType,
      status,
      final_host: hostOf(finalUrl),
      title,
      ...(etag ? { etag } : {}),
      ...(lastModified ? { last_modified: lastModified } : {}),
    };

    let checks = previous ? previous.checks + 1 : 1;
    let firstSeen: string = previous ? previous.first_seen : fetchedAt;
    if (key && nsHash && stateOk) {
      try {
        const metaSame =
          previous !== null &&
          changed === false &&
          previous.meta.etag === meta.etag &&
          previous.meta.last_modified === meta.last_modified &&
          previous.meta.title === meta.title &&
          previous.meta.final_host === meta.final_host &&
          previous.meta.status === meta.status;
        if (previous && changed === false && metaSame) {
          await store.touch(key, fetchedAt);
        } else {
          await store.put({
            key,
            kind: "web",
            namespace_hash: nsHash,
            target,
            content_hash: contentHash,
            snapshot,
            meta,
            fetched_at: fetchedAt,
            ...(previous ? {} : { checks: 1, first_seen: fetchedAt }),
          });
        }
      } catch (err) {
        console.error("web-monitor store write failed:", (err as Error)?.message);
        findings.push({ rule: "state_unavailable", detail: "watch state could not be saved; the next call may re-baseline" });
        checks = previous ? previous.checks + 1 : 1;
      }
    } else if (!key) {
      checks = 1;
      firstSeen = fetchedAt;
    }

    // --- Respond ---
    const wantContent = effective !== "hash" && (include === "always" || (include === "on_change" && (baseline || changed !== false)));
    let content: string | null = null;
    let contentTruncated = false;
    let contentChars: number | null = null;
    if (wantContent) {
      const c = clampContent(snapshot, maxChars);
      content = c.content;
      contentTruncated = c.truncated;
      contentChars = snapshot.length;
    }
    // On a baseline/changed/always answer the title rides along; unchanged stays tiny.
    const showTitle = effective === "text" && (include === "always" || baseline || changed !== false);

    let summary: string;
    if (!stateOk) summary = "fetched; watch state unavailable, so no comparison was possible";
    else if (!key) summary = "baseline only — nothing stored (pass watch_id to compare checks)";
    else if (baseline) summary = "baseline stored";
    else if (changed === false) summary = `unchanged since ${previous!.fetched_at} (${checks} checks)`;
    else if (diff) summary = `changed: +${diff.added_count} / −${diff.removed_count} lines (${changePct}%)`;
    else summary = "changed: content hash differs";

    res.json({
      url: target,
      final_url: finalUrl,
      target_status: status,
      content_type: mediaType,
      mode: effective,
      watch: watch(checks, firstSeen, previous ? previous.fetched_at : null),
      baseline,
      changed,
      conditional_304: false,
      content_hash: contentHash,
      previous_hash: previous ? previous.content_hash : null,
      change_pct: changed ? changePct : null,
      diff: changed ? diff : null,
      title: showTitle ? title : null,
      content,
      content_chars: contentChars,
      content_truncated: contentTruncated,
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
    console.error("Web monitor error:", err);
    res.status(500).json({ error: "Internal server error" });
  }
}

webMonitorRouter.get("/web/monitor", handleWebMonitor);
webMonitorRouter.post("/web/monitor", handleWebMonitor);
