import { Router, type Request, type Response } from "express";
import { validateUrl, ValidationError } from "../utils/validators.js";
import { timeouts } from "../config.js";

export const urlSafetyRouter = Router();

// --- Constants ---

const SUSPICIOUS_TLDS = new Set([
  ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
  ".loan", ".work", ".date", ".racing", ".win", ".download", ".stream", ".gdn",
]);

const BRAND_KEYWORDS = [
  "paypal", "apple", "microsoft", "google", "amazon", "facebook",
  "instagram", "netflix", "bank", "secure", "login", "signin",
  "account", "verify", "update", "confirm",
];

const BRAND_DOMAINS: Record<string, string> = {
  paypal: "paypal.com",
  apple: "apple.com",
  microsoft: "microsoft.com",
  google: "google.com",
  amazon: "amazon.com",
  facebook: "facebook.com",
  instagram: "instagram.com",
  netflix: "netflix.com",
};

// --- Interfaces ---

interface Finding {
  rule: string;
  deduction: number;
  detail: string;
}

// --- Heuristic analysis ---

function analyzeHeuristics(parsed: URL): string[] {
  const flags: string[] = [];
  const hostname = parsed.hostname.toLowerCase();

  // Suspicious TLD
  const lastDot = hostname.lastIndexOf(".");
  if (lastDot !== -1) {
    const tld = hostname.slice(lastDot);
    if (SUSPICIOUS_TLDS.has(tld)) {
      flags.push("suspicious_tld");
    }
  }

  // URL length
  if (parsed.href.length > 100) {
    flags.push("long_url");
  }

  // Excessive encoding in path
  const encodedMatches = parsed.pathname.match(/%[0-9A-Fa-f]{2}/g);
  if (encodedMatches && encodedMatches.length > 3) {
    flags.push("excessive_encoding");
  }

  // IP address as host
  if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
    flags.push("ip_host");
  }

  // Subdomain depth
  const parts = hostname.split(".");
  // subdomains = total parts minus TLD minus main domain
  if (parts.length > 4) {
    flags.push("deep_subdomains");
  }

  // Brand impersonation
  for (const keyword of BRAND_KEYWORDS) {
    if (hostname.includes(keyword)) {
      const brandDomain = BRAND_DOMAINS[keyword];
      if (brandDomain) {
        // Check that hostname is NOT exactly the brand domain or a subdomain of it
        if (hostname !== brandDomain && !hostname.endsWith("." + brandDomain)) {
          flags.push("brand_impersonation");
          break;
        }
      } else {
        // Keywords without a specific domain (bank, secure, login, etc.)
        flags.push("brand_impersonation");
        break;
      }
    }
  }

  // Homograph / punycode
  if (hostname.includes("xn--")) {
    flags.push("homograph_risk");
  }

  return flags;
}

// --- Reputation sources ---
//
// The verdict stands on reputation lookups; heuristics alone are NOT a verdict.
// Until 2026-12-15 URLhaus was called without its Auth-Key, answered 401, and
// that was read as "not listed": every URL graded A/100 "clean" at $0.01 a call.
// The rule now: every CONFIGURED source must answer, at least one must be
// configured, and anything else throws ReputationUnavailableError, which the
// handlers turn into a 503 (a 5xx is never settled, so the caller is not
// charged for a non-answer).
//
//   WEB_RISK_API_KEY   Google Cloud Web Risk Lookup API (uris.search). Licensed
//                      for commercial use; Google's Safe Browsing API is not.
//                      Terms: attribute + advisory notice on any warning, and do
//                      not reuse a match past its expireTime (we never cache).
//   URLHAUS_AUTH_KEY   abuse.ch URLhaus. abuse.ch terms: free keys are for
//                      not-for-profit use; commercial use is a paid Spamhaus
//                      subscription. Only set it under such a licence.

const WEB_RISK_THREAT_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"];

export const WEB_RISK_ADVISORY =
  "Advisory provided by Google. Google works to provide the most accurate and up-to-date " +
  "information about unsafe web resources, but cannot guarantee that its information is " +
  "comprehensive and error-free: some risky sites may not be identified, and some safe " +
  "sites may be identified in error.";

/** No verdict: a reputation source is unconfigured, failed, or timed out. */
export class ReputationUnavailableError extends Error {
  constructor(public readonly reasons: string[]) {
    super(`reputation lookup unavailable: ${reasons.join("; ")}`);
    this.name = "ReputationUnavailableError";
  }
}

interface UrlhausResult {
  listed: boolean;
  status: string | null;
  threat: string | null;
  families: string[];
  reference: string | null;
  spamhausDbl: string | null;
  surbl: boolean | null;
}

interface WebRiskResult {
  listed: boolean;
  threatTypes: string[];
}

/** Fetch + body read under one deadline; never puts a key in an error message. */
async function fetchJson(
  label: string,
  url: string,
  init: RequestInit,
): Promise<Record<string, any>> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeouts.urlSafety);
  try {
    let response: globalThis.Response;
    try {
      response = await fetch(url, { ...init, signal: controller.signal });
    } catch (err) {
      throw new Error(`${label}: ${(err as Error)?.name === "AbortError" ? "timeout" : "network error"}`);
    }
    if (!response.ok) throw new Error(`${label}: HTTP ${response.status}`);
    try {
      const data = await response.json();
      if (!data || typeof data !== "object") throw new Error("not an object");
      return data as Record<string, any>;
    } catch (err) {
      throw new Error(`${label}: ${(err as Error)?.name === "AbortError" ? "timeout" : "unreadable response"}`);
    }
  } finally {
    clearTimeout(timer);
  }
}

async function lookupUrlhaus(href: string, authKey: string): Promise<UrlhausResult> {
  const data = await fetchJson("urlhaus", "https://urlhaus-api.abuse.ch/v1/url/", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", "Auth-Key": authKey },
    body: new URLSearchParams({ url: href }).toString(),
  });
  if (data.query_status === "no_results") {
    return { listed: false, status: null, threat: null, families: [], reference: null, spamhausDbl: null, surbl: null };
  }
  if (data.query_status !== "is_url") {
    // unknown_auth_key, invalid_url, http_post_expected, a missing field...: no answer.
    throw new Error(`urlhaus: query_status ${String(data.query_status ?? "missing")}`);
  }
  const families = new Set<string>();
  if (Array.isArray(data.tags)) {
    for (const tag of data.tags) if (typeof tag === "string") families.add(tag);
  }
  if (Array.isArray(data.payloads)) {
    for (const payload of data.payloads) {
      if (payload?.signature && typeof payload.signature === "string") families.add(payload.signature);
    }
  }
  const bl = data.blacklists ?? {};
  return {
    listed: true,
    status: data.url_status ?? null,
    threat: data.threat ?? null,
    families: [...families],
    reference: data.urlhaus_reference ?? null,
    spamhausDbl: typeof bl.spamhaus_dbl === "string" ? bl.spamhaus_dbl : null,
    surbl: typeof bl.surbl === "string" ? bl.surbl === "listed" : null,
  };
}

async function lookupWebRisk(href: string, apiKey: string): Promise<WebRiskResult> {
  const qs = new URLSearchParams();
  for (const t of WEB_RISK_THREAT_TYPES) qs.append("threatTypes", t);
  qs.set("uri", href);
  qs.set("key", apiKey);
  const data = await fetchJson("web_risk", `https://webrisk.googleapis.com/v1/uris:search?${qs}`, {
    method: "GET",
  });
  // A match is {"threat":{"threatTypes":[...],"expireTime":...}}; no match is {}.
  const types = data.threat?.threatTypes;
  if (data.threat !== undefined && !Array.isArray(types)) {
    throw new Error("web_risk: malformed threat");
  }
  const threatTypes = Array.isArray(types) ? types.filter((t: unknown): t is string => typeof t === "string") : [];
  return { listed: threatTypes.length > 0, threatTypes };
}

// --- Grading ---

function buildFindings(
  urlhaus: UrlhausResult | null,
  webRisk: WebRiskResult | null,
  heuristicFlags: string[],
): { findings: Finding[]; score: number; grade: string } {
  let score = 100;
  const findings: Finding[] = [];

  function deduct(rule: string, deduction: number, detail: string) {
    findings.push({ rule, deduction: -deduction, detail });
    score -= deduction;
  }

  if (webRisk?.listed) {
    deduct(
      "google_web_risk_listed",
      60,
      `URL is on Google's unsafe-URL list (${webRisk.threatTypes.join(", ")}). ${WEB_RISK_ADVISORY}`,
    );
  }

  if (urlhaus?.listed) {
    deduct("in_urlhaus_database", 60, "URL found in URLhaus malware database");
    if (urlhaus.status === "online") {
      deduct("active_threat", 20, "URL is currently online and serving malware");
    }
  }

  for (const flag of heuristicFlags) {
    switch (flag) {
      case "brand_impersonation":
        deduct("brand_impersonation", 25, "URL host contains brand keyword but is not the official domain");
        break;
      case "suspicious_tld":
        deduct("suspicious_tld", 15, "URL uses a TLD with high phishing correlation");
        break;
      case "ip_host":
        deduct("ip_host", 20, "URL uses an IP address instead of a domain name");
        break;
      case "excessive_encoding":
        deduct("excessive_encoding", 10, "URL path contains excessive percent-encoding");
        break;
      case "deep_subdomains":
        deduct("deep_subdomains", 10, "URL host has unusually deep subdomain nesting");
        break;
      case "long_url":
        deduct("long_url", 5, "URL length exceeds 100 characters");
        break;
      case "homograph_risk":
        deduct("homograph_risk", 20, "URL host contains punycode (xn--), possible homograph attack");
        break;
    }
  }

  score = Math.max(0, score);

  let grade: string;
  if (score >= 90) grade = "A";
  else if (score >= 75) grade = "B";
  else if (score >= 55) grade = "C";
  else if (score >= 30) grade = "D";
  else grade = "F";

  return { findings, score, grade };
}

function classifyThreat(
  listed: boolean,
  heuristicFlags: string[],
): { threat_classification: string; confidence: string } {
  if (listed) {
    return { threat_classification: "malicious", confidence: "high" };
  }
  if (heuristicFlags.length >= 2) {
    return { threat_classification: "suspicious", confidence: "medium" };
  }
  if (heuristicFlags.length === 1) {
    return { threat_classification: "suspicious", confidence: "low" };
  }
  return { threat_classification: "clean", confidence: "none" };
}

// --- Extracted analysis logic (shared with the url-safety-full aggregator) ---

export interface ReputationSource {
  source: "google_web_risk" | "urlhaus";
  listed: boolean;
}

export interface UrlSafetyResult {
  url: string;
  /** Which lookups produced this verdict. Never empty: no source, no verdict (503). */
  reputation_sources: ReputationSource[];
  /** Google's unsafe-URL list via Web Risk; null when Web Risk is not configured. */
  blacklisted_gsb: boolean | null;
  web_risk_threat_types: string[];
  /** Null when URLhaus is not configured. */
  in_urlhaus: boolean | null;
  urlhaus_status: string | null;
  threat_type: string | null;
  malware_families: string[];
  blacklisted_surbl: boolean | null;
  spamhaus_dbl: string | null;
  urlhaus_reference: string | null;
  heuristic_flags: string[];
  threat_classification: string;
  confidence: string;
  score: number;
  grade: string;
  findings: Finding[];
  /** Present when Google Web Risk was consulted (its terms require it). */
  advisory?: string;
}

/**
 * Core URL-safety analysis: reputation lookups plus heuristic scoring.
 * Deliberately performs NO SSRF check — it never fetches the target itself,
 * only queries the reputation APIs. Throws ReputationUnavailableError when no
 * reputation verdict can be given; callers must NOT answer 200 in that case.
 */
export async function runUrlSafety(rawUrl: string): Promise<UrlSafetyResult> {
  const parsed = validateUrl(rawUrl);
  const webRiskKey = process.env.WEB_RISK_API_KEY?.trim();
  const urlhausKey = process.env.URLHAUS_AUTH_KEY?.trim();

  if (!webRiskKey && !urlhausKey) {
    throw new ReputationUnavailableError(["no reputation source configured"]);
  }

  const [wrR, uhR] = await Promise.allSettled([
    webRiskKey ? lookupWebRisk(parsed.href, webRiskKey) : Promise.resolve(null),
    urlhausKey ? lookupUrlhaus(parsed.href, urlhausKey) : Promise.resolve(null),
  ]);
  const reasons: string[] = [];
  for (const r of [wrR, uhR]) {
    if (r.status === "rejected") reasons.push((r.reason as Error)?.message ?? "lookup failed");
  }
  if (reasons.length > 0) throw new ReputationUnavailableError(reasons);

  const webRisk = (wrR as PromiseFulfilledResult<WebRiskResult | null>).value;
  const urlhaus = (uhR as PromiseFulfilledResult<UrlhausResult | null>).value;

  const reputation_sources: ReputationSource[] = [];
  if (webRisk) reputation_sources.push({ source: "google_web_risk", listed: webRisk.listed });
  if (urlhaus) reputation_sources.push({ source: "urlhaus", listed: urlhaus.listed });
  const listed = reputation_sources.some((s) => s.listed);

  const heuristicFlags = analyzeHeuristics(parsed);
  const { threat_classification, confidence } = classifyThreat(listed, heuristicFlags);
  const { findings, score, grade } = buildFindings(urlhaus, webRisk, heuristicFlags);

  return {
    url: parsed.href,
    reputation_sources,
    blacklisted_gsb: webRisk ? webRisk.listed : null,
    web_risk_threat_types: webRisk?.threatTypes ?? [],
    in_urlhaus: urlhaus ? urlhaus.listed : null,
    urlhaus_status: urlhaus?.status ?? null,
    threat_type: urlhaus?.threat ?? (webRisk?.threatTypes[0]?.toLowerCase() ?? null),
    malware_families: urlhaus?.families ?? [],
    blacklisted_surbl: urlhaus?.surbl ?? null,
    spamhaus_dbl: urlhaus?.spamhausDbl ?? null,
    urlhaus_reference: urlhaus?.reference ?? null,
    heuristic_flags: heuristicFlags,
    threat_classification,
    confidence,
    score,
    grade,
    findings,
    ...(webRisk ? { advisory: WEB_RISK_ADVISORY } : {}),
  };
}

/** The 503 every URL-safety route sends when no reputation verdict exists. Not charged. */
export function sendReputationUnavailable(res: Response, err: ReputationUnavailableError): void {
  res.setHeader("Retry-After", "60");
  res.status(503).json({
    error: "URL reputation lookup unavailable — no safety verdict was produced and you were not charged",
    reputation_errors: err.reasons,
    retry_after_seconds: 60,
  });
}

// --- Route handler ---

urlSafetyRouter.get("/url-safety/check", async (req: Request, res: Response) => {
  try {
    const rawUrl = req.query.url as string | undefined;

    if (!rawUrl) {
      res.status(400).json({ error: "url is required" });
      return;
    }

    res.json(await runUrlSafety(rawUrl));
  } catch (err) {
    if (err instanceof ValidationError) {
      res.status(400).json({ error: err.message });
      return;
    }
    if (err instanceof ReputationUnavailableError) {
      console.error("URL safety: reputation unavailable:", err.reasons.join("; "));
      sendReputationUnavailable(res, err);
      return;
    }
    console.error("URL safety error:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});
