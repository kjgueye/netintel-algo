import { Router, type Request, type Response } from "express";
import net from "node:net";
import tls from "node:tls";
import { timeouts } from "../config.js";
import { rdapServerForTld } from "../utils/rdap-servers.js";
import { checkSsrf, validateDomain, ValidationError } from "../utils/validators.js";
import { isDnsblListing, nsPresence, queryDnsChecked, resolveTxt, DnsUnavailableError } from "../utils/dns-resolvers.js";
import { classifySectionFailure, sectionFailure, type SectionFailure } from "../utils/section-failure.js";
import { safeFetch } from "../utils/safe-fetch.js";

export const domainReportRouter = Router();

// --- Types ---

interface Finding {
  rule: string;
  deduction: number;
  detail: string;
}

interface WhoisSection {
  error?: SectionFailure["error"];
  detail?: string;
  available: boolean;
  registrar: string | null;
  created_at: string | null;
  expires_at: string | null;
  days_until_expiry: number | null;
  status: string[];
}

interface DnsSection {
  error?: SectionFailure["error"];
  detail?: string;
  available: boolean;
  a_records: string[];
  mx_records: string[];
  ns_records: string[];
  txt_records: string[];
}

interface SslSection {
  error?: SectionFailure["error"];
  detail?: string;
  available: boolean;
  issuer: string | null;
  valid_from: string | null;
  valid_to: string | null;
  days_until_expiry: number | null;
  san_count: number;
}

interface TechSection {
  error?: SectionFailure["error"];
  detail?: string;
  available: boolean;
  server: string | null;
  cdn: string | null;
  cms: string | null;
  waf: string | null;
}

interface BlacklistSection {
  error?: SectionFailure["error"];
  detail?: string;
  available: boolean;
  listed_count: number;
  lists_checked: number;
  listed_on: string[];
}

// 5 fastest major DNSBLs — keeps total report latency reasonable
const DNSBLS = [
  "zen.spamhaus.org",
  "bl.spamcop.net",
  "b.barracudacentral.org",
  "dnsbl.sorbs.net",
  "xbl.spamhaus.org",
];

const USER_AGENT = "Mozilla/5.0 (compatible; NetIntel/1.0; +https://netintel.dev)";
const MAX_BODY_BYTES = 150 * 1024;

// --- Generic helpers ---

function calculateGrade(score: number): string {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 55) return "C";
  if (score >= 30) return "D";
  return "F";
}

function riskLevel(score: number): string {
  if (score >= 75) return "low";
  if (score >= 50) return "medium";
  return "high";
}

function daysBetween(from: Date, to: Date): number {
  return Math.floor((to.getTime() - from.getTime()) / (1000 * 60 * 60 * 24));
}

function reverseIp(ip: string): string {
  return ip.split(".").reverse().join(".");
}

/** A section sentinel plus the classified reason it is empty. */
function unavailable<T extends { available: boolean }>(empty: T, failure: SectionFailure): T {
  return { ...empty, error: failure.error, detail: failure.detail };
}
function unavailableFrom<T extends { available: boolean }>(empty: T, reason: unknown): T {
  return unavailable(empty, classifySectionFailure(reason));
}

/** `{ error, detail }` for a failed section, nothing for a healthy one. */
function reason(section: { available: boolean; error?: string; detail?: string }): { error?: string; detail?: string } {
  return section.available ? {} : { error: section.error, detail: section.detail };
}

function settledValue<T>(result: PromiseSettledResult<T>, fallback: T): T {
  return result.status === "fulfilled" ? result.value : fallback;
}

// --- WHOIS / RDAP ---

function extractRegistrar(entities: unknown): string | null {
  if (!Array.isArray(entities)) return null;
  for (const entity of entities) {
    const e = entity as Record<string, unknown>;
    const roles = e.roles as string[] | undefined;
    if (!roles?.includes("registrar")) continue;
    const vcardArray = e.vcardArray as unknown[] | undefined;
    if (Array.isArray(vcardArray) && Array.isArray(vcardArray[1])) {
      for (const field of vcardArray[1] as unknown[][]) {
        if (Array.isArray(field) && field[0] === "fn") return String(field[3]);
      }
    }
  }
  return null;
}

function extractEvents(events: unknown): { created_at: string | null; expires_at: string | null } {
  const result = { created_at: null as string | null, expires_at: null as string | null };
  if (!Array.isArray(events)) return result;
  for (const evt of events) {
    const e = evt as Record<string, unknown>;
    if (e.eventAction === "registration") result.created_at = (e.eventDate as string) ?? null;
    else if (e.eventAction === "expiration") result.expires_at = (e.eventDate as string) ?? null;
  }
  return result;
}

function extractStatus(statusArr: unknown): string[] {
  if (!Array.isArray(statusArr)) return [];
  return statusArr
    .map((s) =>
      String(s)
        .replace(/https?:\/\/icann\.org\/epp#/i, "")
        .replace(/([A-Z])/g, " $1")
        .trim()
        .toLowerCase()
    )
    .filter((s) => s.length > 0);
}

const WHOIS_EMPTY: WhoisSection = {
  available: false,
  registrar: null,
  created_at: null,
  expires_at: null,
  days_until_expiry: null,
  status: [],
};

async function whoisCheck(domain: string): Promise<WhoisSection> {
  try {
    const tld = domain.slice(domain.lastIndexOf(".") + 1);

    const bootstrapRes = await fetch("https://data.iana.org/rdap/dns.json", {
      signal: AbortSignal.timeout(timeouts.domainReport),
    });
    if (!bootstrapRes.ok) return unavailable(WHOIS_EMPTY, sectionFailure("upstream_http_error", `IANA RDAP bootstrap returned ${bootstrapRes.status}`));
    const bootstrap = (await bootstrapRes.json()) as { services: string[][][] };

    // IANA bootstrap first, then the supplemental ccTLD map (utils/rdap-servers.ts).
    const rdapBaseUrl = rdapServerForTld(bootstrap, tld);
    if (!rdapBaseUrl) {
      return unavailable(WHOIS_EMPTY, sectionFailure("unsupported_tld", `no public RDAP service exists for .${tld} — registration data cannot be fetched`));
    }

    await checkSsrf(new URL(rdapBaseUrl).hostname);

    const rdapRes = await fetch(`${rdapBaseUrl}/domain/${domain}`, {
      signal: AbortSignal.timeout(timeouts.domainReport),
    });
    if (rdapRes.status === 404) return unavailable(WHOIS_EMPTY, sectionFailure("not_found", `the .${tld} registry has no RDAP record for ${domain}`));
    if (!rdapRes.ok) return unavailable(WHOIS_EMPTY, sectionFailure("upstream_http_error", `RDAP server returned ${rdapRes.status}`));
    const data = (await rdapRes.json()) as Record<string, unknown>;

    const dates = extractEvents(data.events);
    const daysUntilExpiry = dates.expires_at
      ? daysBetween(new Date(), new Date(dates.expires_at))
      : null;

    return {
      available: true,
      registrar: extractRegistrar(data.entities),
      created_at: dates.created_at,
      expires_at: dates.expires_at,
      days_until_expiry: daysUntilExpiry,
      status: extractStatus(data.status),
    };
  } catch (err) {
    return unavailableFrom(WHOIS_EMPTY, err);
  }
}

// --- DNS records ---

const DNS_EMPTY: DnsSection = {
  available: false,
  a_records: [],
  mx_records: [],
  ns_records: [],
  txt_records: [],
};

async function dnsCheck(domain: string): Promise<DnsSection> {
  try {
    const [a, mx, ns, txtRecords] = await Promise.all([
      queryDnsChecked(domain, "A"),
      queryDnsChecked(domain, "MX"),
      queryDnsChecked(domain, "NS"),
      resolveTxt(domain),
    ]);
    // No reply at all → this section is unavailable, not "no records".
    if (a.failed && mx.failed && ns.failed) throw new DnsUnavailableError("DNS section");
    const [aAnswers, mxAnswers, nsAnswers] = [a.answers, mx.answers, ns.answers];

    return {
      available: true,
      a_records: aAnswers.map((a) => a.address!).filter(Boolean),
      mx_records: mxAnswers.map((a) => (a.exchange || "").replace(/\.$/, "")).filter(Boolean),
      ns_records: nsAnswers.map((a) => (a.ns || "").replace(/\.$/, "")).filter(Boolean),
      txt_records: txtRecords,
    };
  } catch (err) {
    return unavailableFrom(DNS_EMPTY, err);
  }
}

// --- SSL certificate ---

const SSL_EMPTY: SslSection = {
  available: false,
  issuer: null,
  valid_from: null,
  valid_to: null,
  days_until_expiry: null,
  san_count: 0,
};

function getCertField(obj: tls.Certificate | undefined, key: string): string | null {
  if (!obj) return null;
  const val = (obj as unknown as Record<string, unknown>)[key];
  return typeof val === "string" ? val : null;
}

function toIso(value: string | undefined): string | null {
  if (!value) return null;
  const d = new Date(value);
  return isNaN(d.getTime()) ? value : d.toISOString();
}

function tlsConnect(host: string, port: number): Promise<tls.PeerCertificate> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      { host, port, servername: host, timeout: timeouts.domainReport, rejectUnauthorized: false },
      () => {
        const cert = socket.getPeerCertificate(true);
        socket.destroy();
        resolve(cert);
      }
    );
    socket.on("error", reject);
    socket.on("timeout", () => {
      socket.destroy();
      reject(new Error("Connection timed out"));
    });
  });
}

async function sslCheck(domain: string): Promise<SslSection> {
  try {
    await checkSsrf(domain);
    const cert = await tlsConnect(domain, 443);
    if (!cert || !cert.valid_to) return unavailable(SSL_EMPTY, sectionFailure("tls_failed", "the server completed the handshake but presented no certificate"));

    const validTo = new Date(cert.valid_to);
    const daysUntilExpiry = isNaN(validTo.getTime()) ? null : daysBetween(new Date(), validTo);

    let sanCount = 0;
    if (cert.subjectaltname) {
      sanCount = cert.subjectaltname
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s.startsWith("DNS:")).length;
    }

    return {
      available: true,
      // CN first, O fallback — the same precedence as /domain-report/full and
      // /ssl/analyze. The old O-first read made the two reports name different
      // issuers for the same cert ("SSL Corporation" vs "Cloudflare TLS
      // Issuing ECC CA 3"; 2026-07-30 sweep audit).
      issuer: getCertField(cert.issuer, "CN") ?? getCertField(cert.issuer, "O"),
      valid_from: toIso(cert.valid_from),
      valid_to: toIso(cert.valid_to),
      days_until_expiry: daysUntilExpiry,
      san_count: sanCount,
    };
  } catch (err) {
    return unavailableFrom(SSL_EMPTY, err);
  }
}

// --- Tech fingerprint ---

const TECH_EMPTY: TechSection = {
  available: false,
  server: null,
  cdn: null,
  cms: null,
  waf: null,
};

function detectCdn(headers: Headers): string | null {
  if (headers.has("cf-ray")) return "Cloudflare";
  if ((headers.get("server") ?? "").toLowerCase().includes("akamaighost")) return "Akamai";
  if ((headers.get("x-served-by") ?? "").includes("cache-")) return "Fastly";
  return null;
}

function detectCms(html: string): string | null {
  if (html.includes("/wp-content/") || html.includes("/wp-includes/")) return "WordPress";
  if (html.toLowerCase().includes("shopify")) return "Shopify";
  if (html.includes("Drupal.settings")) return "Drupal";
  if (html.includes("squarespace.com")) return "Squarespace";
  if (html.includes("wix.com")) return "Wix";
  const generator = html.match(/<meta\s+name=["']generator["']\s+content=["']([^"']+)["']/i);
  return generator ? generator[1] : null;
}

function detectWaf(headers: Headers): string | null {
  if (headers.has("cf-ray") || (headers.get("server") ?? "").toLowerCase().includes("cloudflare")) {
    return "Cloudflare WAF";
  }
  if (headers.has("x-sucuri-id")) return "Sucuri WAF";
  if (headers.has("x-powered-by-imperva")) return "Imperva WAF";
  return null;
}

async function techCheck(domain: string): Promise<TechSection> {
  try {
    await checkSsrf(domain);
    // Every redirect hop is SSRF-checked before it is requested; the body read
    // is capped at MAX_BODY_BYTES under the same deadline. Any failure —
    // including a blocked hop — leaves this one section empty (TECH_EMPTY).
    const res = await safeFetch(`https://${domain}`, {
      headers: { "User-Agent": USER_AGENT },
      timeoutMs: timeouts.domainReport,
      maxBytes: MAX_BODY_BYTES,
    });
    const html = res.text.slice(0, MAX_BODY_BYTES);

    return {
      available: true,
      server: res.headers.get("server") || null,
      cdn: detectCdn(res.headers),
      cms: detectCms(html),
      waf: detectWaf(res.headers),
    };
  } catch (err) {
    return unavailableFrom(TECH_EMPTY, err);
  }
}

// --- IP blacklist ---

const BLACKLIST_EMPTY: BlacklistSection = {
  available: false,
  listed_count: 0,
  lists_checked: 0,
  listed_on: [],
};

async function blacklistCheck(domain: string): Promise<BlacklistSection> {
  try {
    const aLookup = await queryDnsChecked(domain, "A");
    if (aLookup.failed) throw new DnsUnavailableError("blacklist section");
    const ip = aLookup.answers.map((a) => a.address!).filter(Boolean)[0];
    if (!ip || !net.isIPv4(ip)) return unavailable(BLACKLIST_EMPTY, sectionFailure("dns_unresolvable", "no IPv4 A record to check against the blocklists"));

    const reversed = reverseIp(ip);
    const results = await Promise.allSettled(
      DNSBLS.map(async (host) => {
        const lookup = await queryDnsChecked(`${reversed}.${host}`, "A");
        if (lookup.failed) throw new Error(`no DNS reply for ${host}`); // not checked ≠ not listed
        // isDnsblListing filters Spamhaus in-band refusal codes (127.255.255.x)
        // — from Railway egress those otherwise read as false "listed" verdicts.
        const listed = lookup.answers.some(isDnsblListing);
        return { host, listed };
      })
    );
    if (results.every((r) => r.status === "rejected")) throw new DnsUnavailableError("blacklist section");

    const listedOn: string[] = [];
    for (const r of results) {
      if (r.status === "fulfilled" && r.value.listed) listedOn.push(r.value.host);
    }

    return {
      available: true,
      listed_count: listedOn.length,
      lists_checked: results.filter((r) => r.status === "fulfilled").length,
      listed_on: listedOn,
    };
  } catch (err) {
    return unavailableFrom(BLACKLIST_EMPTY, err);
  }
}

// --- Route handler ---

domainReportRouter.get("/domain-report/analyze", async (req: Request, res: Response) => {
  try {
    const rawDomain = req.query.domain as string | undefined;
    if (!rawDomain) {
      res.status(400).json({
        error: 'domain is required — pass it as a query param, e.g. ?domain=example.com',
      });
      return;
    }

    const domain = validateDomain(rawDomain);

    // A name that does not exist in DNS has nothing to report on. Before
    // 2026-10-11 it produced a billed report with `dns.available: true`, four
    // empty arrays and a D grade built from "no MX", "no SPF", "no SSL" —
    // findings about a domain that does not exist. 422 → nothing is settled.
    const presence = await nsPresence(domain, timeouts.domainReport);
    if (presence === "available") {
      res.status(422).json({
        error: `${domain} does not exist in DNS (NXDOMAIN) — there is nothing to report on. You were not charged.`,
        code: "NXDOMAIN",
        domain,
        dns: { status: "nxdomain" },
      });
      return;
    }

    // All five checks run concurrently — a slow or failing check never blocks the others.
    const [whoisR, dnsR, sslR, techR, blacklistR] = await Promise.allSettled([
      whoisCheck(domain),
      dnsCheck(domain),
      sslCheck(domain),
      techCheck(domain),
      blacklistCheck(domain),
    ]);

    // Each check already classifies its own failure; a rejection that escaped
    // one (should not happen) is classified here so no section is ever a bare
    // `available: false` with no reason.
    const settledOr = <T extends { available: boolean }>(r: PromiseSettledResult<T>, empty: T): T =>
      r.status === "fulfilled" ? r.value : unavailableFrom(empty, r.reason);
    const whois = settledOr(whoisR, WHOIS_EMPTY);
    let dns = settledOr(dnsR, DNS_EMPTY);
    const ssl = settledOr(sslR, SSL_EMPTY);
    const tech = settledOr(techR, TECH_EMPTY);
    const blacklist = settledOr(blacklistR, BLACKLIST_EMPTY);

    // SERVFAIL (lame or broken delegation) resolves nothing but the name does
    // exist: say that, instead of "resolved with no records".
    if (dns.available && presence === "servfail" && dns.a_records.length === 0 && dns.ns_records.length === 0) {
      dns = unavailable(DNS_EMPTY, sectionFailure("dns_unresolvable", "the authoritative nameservers answered SERVFAIL — the name exists but does not resolve"));
    }

    // --- Aggregate risk scoring across all five dimensions ---
    let score = 100;
    const findings: Finding[] = [];
    const deduct = (rule: string, amount: number, detail: string) => {
      findings.push({ rule, deduction: -amount, detail });
      score -= amount;
    };

    // WHOIS
    if (!whois.available) {
      deduct("whois_unavailable", 10, `WHOIS/RDAP registration data unavailable (${whois.error}: ${whois.detail})`);
    } else {
      if (whois.days_until_expiry !== null && whois.days_until_expiry < 30) {
        deduct("domain_expiring_soon", 20, `Domain expires in ${whois.days_until_expiry} days`);
      }
      if (whois.created_at) {
        const daysSinceCreation = daysBetween(new Date(whois.created_at), new Date());
        if (daysSinceCreation >= 0 && daysSinceCreation < 30) {
          deduct("recently_registered", 25, `Domain was registered ${daysSinceCreation} days ago`);
        }
      }
    }

    // SSL
    if (!ssl.available) {
      deduct("ssl_missing", 25, `SSL certificate could not be retrieved (${ssl.error}: ${ssl.detail})`);
    } else if (ssl.days_until_expiry !== null && ssl.days_until_expiry < 14) {
      deduct("ssl_expiring_soon", 20, `SSL certificate expires in ${ssl.days_until_expiry} days`);
    }

    // Blacklist — one deduction per listing
    for (const host of blacklist.listed_on) {
      deduct("ip_blacklisted", 15, `Resolved IP is listed on ${host}`);
    }

    // DNS
    if (dns.available) {
      if (dns.mx_records.length === 0) {
        deduct("no_mx_records", 10, "Domain has no MX records");
      }
      if (!dns.txt_records.some((t) => t.startsWith("v=spf1"))) {
        deduct("no_spf", 10, "No SPF (v=spf1) TXT record found");
      }
    }

    score = Math.max(0, score);

    if (findings.length === 0) {
      findings.push({ rule: "section_ok", deduction: 0, detail: "All five checks completed" });
    }

    res.json({
      domain,
      resolved_ip: dns.a_records[0] ?? null,
      overall_score: score,
      grade: calculateGrade(score),
      risk_level: riskLevel(score),
      sections: {
        whois: {
          available: whois.available,
          ...reason(whois),
          registrar: whois.registrar,
          created_at: whois.created_at,
          expires_at: whois.expires_at,
          days_until_expiry: whois.days_until_expiry,
          status: whois.status,
        },
        dns: {
          available: dns.available,
          ...reason(dns),
          a_records: dns.a_records,
          mx_records: dns.mx_records,
          ns_records: dns.ns_records,
          txt_records: dns.txt_records,
        },
        ssl: {
          available: ssl.available,
          ...reason(ssl),
          issuer: ssl.issuer,
          valid_from: ssl.valid_from,
          valid_to: ssl.valid_to,
          days_until_expiry: ssl.days_until_expiry,
          san_count: ssl.san_count,
        },
        tech: {
          available: tech.available,
          ...reason(tech),
          server: tech.server,
          cdn: tech.cdn,
          cms: tech.cms,
          waf: tech.waf,
        },
        blacklist: {
          available: blacklist.available,
          ...reason(blacklist),
          listed_count: blacklist.listed_count,
          lists_checked: blacklist.lists_checked,
          listed_on: blacklist.listed_on,
        },
      },
      findings,
    });
  } catch (err) {
    if (err instanceof ValidationError) {
      res.status(400).json({ error: err.message });
      return;
    }
    console.error("domain-report error:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});
