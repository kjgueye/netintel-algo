import DNS from "dns2";
import dgram from "node:dgram";
import dns from "node:dns/promises";
import { timeouts } from "../config.js";

export interface DnsAnswer {
  name: string;
  type: number;
  class: number;
  ttl: number;
  address?: string;
  data?: string;
  exchange?: string;
  priority?: number;
  ns?: string;
  primary?: string;
  admin?: string;
  serial?: number;
  refresh?: number;
  retry?: number;
  expiration?: number;
  minimum?: number;
}

/**
 * Whether a DNSBL A-record answer is a genuine LISTING, as opposed to an
 * in-band error/refusal code.
 *
 * DNSBLs signal listings inside 127.0.0.0/8 (Spamhaus: 127.0.0.2-11), but
 * Spamhaus also signals ERRORS in-band: 127.255.255.252 (malformed query),
 * .254 (query via public/open resolver — refused), .255 (rate limited).
 * Queries from shared datacenter egress (Railway) routinely get those
 * refusals, and counting them as listings made clean IPs (8.8.8.8!) come
 * back "listed on 3 Spamhaus zones → block" in prod (caught live via
 * test:pay, 2026-07-07). 127.0.0.1 is likewise a resolver-hijack/whitelist
 * sentinel, never a listing.
 */
export function isDnsblListing(answer: DnsAnswer): boolean {
  const addr = answer.address;
  if (!addr || !addr.startsWith("127.")) return false;
  if (addr.startsWith("127.255.")) return false; // Spamhaus error band
  if (addr === "127.0.0.1") return false; // hijack/whitelist sentinel
  return true;
}

/* ---- DNS-over-HTTPS (JSON) — for DNSSEC record types ------------------------
   dns2 is UDP-only and never sets the EDNS DO flag, so DS comes back empty and
   DNSKEY truncates — which made /dnssec/validate grade every SIGNED domain F
   (caught by the 2026-07-18 eval sweep: example.com "no DNSSEC" vs ground
   truth 1 DS + 4 DNSKEYs). DoH JSON returns these types reliably AND carries
   the resolver's AD (authenticated-data) bit — proof the chain validates.
   Google primary, Cloudflare fallback; failure → empty (callers degrade). */

const DOH_TYPE_NUM: Record<string, number> = {
  DS: 43, DNSKEY: 48, RRSIG: 46, NSEC: 47, NSEC3PARAM: 51, SOA: 6,
};

export interface DohResult {
  /** Answers of the REQUESTED type only (DoH includes RRSIGs alongside when do=1). */
  answers: DnsAnswer[];
  /** The validating resolver's AD bit — true = chain of trust verified upstream. */
  ad: boolean;
  /** RRSIG records that rode along in the same answer (do=1). */
  rrsigCount: number;
}

export async function dohQuery(domain: string, type: keyof typeof DOH_TYPE_NUM): Promise<DohResult> {
  const q = `name=${encodeURIComponent(domain)}&type=${type}&do=1`;
  const urls = [
    `https://dns.google/resolve?${q}`,
    `https://cloudflare-dns.com/dns-query?${q}`,
  ];
  for (const url of urls) {
    try {
      const res = await fetch(url, {
        headers: { accept: "application/dns-json" },
        signal: AbortSignal.timeout(timeouts.dns),
      });
      if (!res.ok) continue;
      const j: any = await res.json();
      const all: any[] = Array.isArray(j.Answer) ? j.Answer : [];
      const want = DOH_TYPE_NUM[type];
      return {
        ad: j.AD === true,
        answers: all
          .filter((a) => a.type === want)
          .map((a) => ({ name: String(a.name ?? domain), type: a.type, class: 1, ttl: a.TTL ?? 0, data: String(a.data ?? "") })),
        rrsigCount: all.filter((a) => a.type === 46).length,
      };
    } catch {
      // try the next resolver
    }
  }
  return { answers: [], ad: false, rrsigCount: 0 };
}

// dns2 expects string type names
export const RECORD_TYPES = {
  A: "A",
  NS: "NS",
  CNAME: "CNAME",
  SOA: "SOA",
  PTR: "PTR",
  MX: "MX",
  TXT: "TXT",
  AAAA: "AAAA",
} as const;

/* ---- Bounded UDP transport for dns2 ----------------------------------------
   dns2 2.1.0 IGNORES its `timeout` option: query() builds the UDP client without
   it, and client/udp.js has no timer. One lost reply packet left the promise —
   and the socket — pending forever, so the paid request hung until Railway's
   5-minute edge limit returned a 502 and nothing settled. Caught 2026-11-13 by
   the Bazaar warm-up sweep: /dns/lookup, /ip-risk/score, /ip-blacklist/check and
   /domain-report/analyze each hung 300 s (logged as 499, never reached our
   failure log, so invisible on the dashboard).

   This replaces only the transport: every attempt has a deadline, the socket is
   always closed, a reply with the wrong id is ignored (dns2 asserted on it, which
   throws inside the socket's event handler) and a lost packet is retried once.
   A healthy resolver answers in 5–20 ms, so UDP gets half of `timeouts.dns`
   (2 × 750 ms) and the DoH fallback in queryDnsChecked() gets the full budget.

   WHY UDP WENT SILENT (2026-11-13): Railway "Static Outbound IPs" (enabled
   ~2026-11-05) dropped every UDP DNS reply. With them disabled, all ten public
   resolvers answered in 4–19 ms from the same code. Hence the DoH fallback: a
   transport can break silently, and the answer must not depend on one path. */
const BOUNDED_UDP_ATTEMPTS = 2;
const UDP_ATTEMPT_MS = Math.max(250, Math.floor(timeouts.dns / (2 * BOUNDED_UDP_ATTEMPTS)));

export function boundedUdpQuery(
  name: string,
  type: string,
  server: string,
  port: number,
  timeoutMs: number
): Promise<{ answers?: DnsAnswer[] }> {
  const Packet = DNS.Packet;
  const query = new Packet();
  query.header.id = Math.floor(Math.random() * 0x10000);
  query.header.rd = 1;
  query.questions.push({ name, class: Packet.CLASS.IN, type: Packet.TYPE[type] });
  const socket = dgram.createSocket("udp4");
  return new Promise((resolve, reject) => {
    let done = false;
    const finish = (err: Error | null, res?: { answers?: DnsAnswer[] }) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        socket.close();
      } catch {
        /* already closed */
      }
      if (err) reject(err);
      else resolve(res!);
    };
    const timer = setTimeout(
      () => finish(new Error(`DNS ${type} ${name} @${server}: no reply within ${timeoutMs} ms`)),
      timeoutMs
    );
    socket.on("message", (msg: Buffer) => {
      let res: { header: { id: number }; answers?: DnsAnswer[] };
      try {
        res = Packet.parse(msg);
      } catch {
        return; // garbage — keep waiting; the deadline still bounds us
      }
      if (res.header.id !== query.header.id) return; // stray/late reply
      finish(null, res);
    });
    socket.on("error", (e: Error) => finish(e));
    socket.send(query.toBuffer(), port, server, (e) => {
      if (e) finish(e);
    });
  });
}

async function boundedUdpResolve(name: string, type: string, server: string, port: number) {
  let lastErr: unknown;
  for (let i = 0; i < BOUNDED_UDP_ATTEMPTS; i++) {
    try {
      return await boundedUdpQuery(name, type, server, port, UDP_ATTEMPT_MS);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

// dns2 picks its transport as DNS[resolverProtocol + "Client"]({ dns, port }).
(DNS as unknown as Record<string, unknown>).BoundedUDPClient =
  ({ dns: server = "8.8.8.8", port = 53 }: { dns?: string; port?: number } = {}) =>
  (name: string, type = "A") =>
    boundedUdpResolve(name, type, server, port);

/* ---- DNS-over-HTTPS fallback (RFC 8484 wire format) ------------------------
   Same dns2 Packet on both paths, so a DoH answer has exactly the shape a UDP
   answer has and no caller changes. Only resolvers whose DoH endpoint was
   verified to answer Node's fetch are mapped (2026-11-13): Quad9 answers HTTP 505
   (it needs HTTP/2) and its body even parses into a garbage packet, so a DoH
   reply is trusted only on 2xx + application/dns-message. Quad9, Comodo and
   Verisign stay UDP-only. A PINNED resolver (propagation checks) never falls back
   to a different operator — that would report another resolver's view as its. */
const DOH_BY_RESOLVER: Record<string, string> = {
  "8.8.8.8": "https://dns.google/dns-query",
  "8.8.4.4": "https://8.8.4.4/dns-query",
  "1.1.1.1": "https://1.1.1.1/dns-query",
  "1.0.0.1": "https://1.0.0.1/dns-query",
  "208.67.222.222": "https://doh.opendns.com/dns-query",
  "208.67.220.220": "https://doh.opendns.com/dns-query",
  "185.228.168.168": "https://doh.cleanbrowsing.org/doh/family-filter/",
};
/** Unpinned queries (no nameserver named): Google, then Cloudflare. */
const DOH_DEFAULT_CHAIN = ["https://dns.google/dns-query", "https://1.1.1.1/dns-query"];

interface ParsedDnsMessage {
  header: { id: number; rcode?: number };
  answers?: DnsAnswer[];
}

export async function dohWireQuery(
  name: string,
  type: string,
  url: string,
  timeoutMs: number
): Promise<ParsedDnsMessage> {
  const Packet = DNS.Packet;
  const query = new Packet();
  query.header.id = 0; // RFC 8484 §4.1: id 0 keeps responses cacheable
  query.header.rd = 1;
  query.questions.push({ name, class: Packet.CLASS.IN, type: Packet.TYPE[type] });
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${url}?dns=${query.toBase64URL()}`, {
      headers: { accept: "application/dns-message" },
      signal: controller.signal,
    });
    const contentType = res.headers.get("content-type") ?? "";
    if (!res.ok || !contentType.includes("application/dns-message")) {
      throw new Error(`DoH ${url}: HTTP ${res.status} ${contentType || "(no content-type)"}`);
    }
    // The timer stays armed through the body read, not just the headers.
    return Packet.parse(Buffer.from(await res.arrayBuffer())) as ParsedDnsMessage;
  } finally {
    clearTimeout(timer);
  }
}

export interface DnsLookup {
  answers: DnsAnswer[];
  /** True only when NO path got a reply (timeout / network / HTTP failure). An
   *  NXDOMAIN or SERVFAIL is a reply about the name, so it is never `failed`. */
  failed: boolean;
  rcode?: number;
  via?: "udp" | "doh";
}

/**
 * One DNS question, UDP first (bounded) and DoH when UDP gets no reply. Use this
 * when "no records" and "could not ask" must be told apart — they decide whether
 * a paid answer is true. queryDns() below is the old contract ([] for both).
 */
export async function queryDnsChecked(
  domain: string,
  type: string,
  nameserver?: string
): Promise<DnsLookup> {
  try {
    const response = await new DNS({
      nameServers: [nameserver || "8.8.8.8"],
      resolverProtocol: "BoundedUDP",
    }).resolve(domain, type);
    return { answers: (response.answers || []) as DnsAnswer[], failed: false, rcode: response.header?.rcode, via: "udp" };
  } catch {
    // no UDP reply — try DoH
  }
  const chain = nameserver ? (DOH_BY_RESOLVER[nameserver] ? [DOH_BY_RESOLVER[nameserver]] : []) : DOH_DEFAULT_CHAIN;
  for (const url of chain) {
    try {
      const msg = await dohWireQuery(domain, type, url, timeouts.dns);
      return { answers: msg.answers || [], failed: false, rcode: msg.header?.rcode, via: "doh" };
    } catch {
      // next DoH endpoint
    }
  }
  return { answers: [], failed: true };
}

export async function queryDns(
  domain: string,
  type: string,
  nameserver?: string
): Promise<DnsAnswer[]> {
  return (await queryDnsChecked(domain, type, nameserver)).answers;
}

/**
 * Every lookup a DNS-backed answer depends on got no reply. Routes turn this into
 * a 503 so the x402 payment is NOT settled: during the 2026-11 outage the routes
 * that caught the failure themselves charged for "propagation 0%", "clean on all
 * 15 blacklists" and "domain does not resolve" — all false.
 */
export class DnsUnavailableError extends Error {
  readonly status = 503;
  readonly retryAfterSeconds = 30;
  constructor(what: string) {
    super(`${what}: every DNS lookup failed — our resolvers were unreachable, so there is no answer to give. You were not charged; retry in about 30 seconds.`);
    this.name = "DnsUnavailableError";
  }
}

/** The 503 body for a DnsUnavailableError (sets Retry-After). */
export function sendDnsUnavailable(
  res: { set: (k: string, v: string) => unknown; status: (n: number) => { json: (b: unknown) => unknown } },
  err: DnsUnavailableError
): void {
  res.set("Retry-After", String(err.retryAfterSeconds));
  res.status(503).json({ error: err.message, error_code: "DNS_UNAVAILABLE", retry_after_seconds: err.retryAfterSeconds });
}

/* ---- Registration-oriented NS presence --------------------------------------
   queryDns() collapses every failure — NXDOMAIN, SERVFAIL, timeout — into [],
   which availability checkers then read as "no NS records → available". That is
   wrong for SERVFAIL: registered domains with broken (lame) delegation SERVFAIL,
   and parked/held names — exactly what name generators and typosquat variations
   produce — do this constantly. The 2026-07-30 catalog sweep caught /name-gen
   claiming cloudify.com, cloudio.com and joincloud.com "available"; all three
   are registered and SERVFAIL. Node's c-ares resolver surfaces the rcode as the
   error code, so callers can tell the cases apart. */

export type NsPresence =
  /** NS answers exist, or the name exists without NS (NOERROR) — registered. */
  | "registered"
  /** NXDOMAIN — the name does not exist in DNS; genuinely available. */
  | "available"
  /** SERVFAIL — in practice a registered domain with lame delegation. */
  | "servfail"
  /** Timeout / refusal / network failure — no verdict either way. */
  | "unknown";

export async function nsPresence(
  domain: string,
  timeoutMs?: number
): Promise<NsPresence> {
  // Half the budget for UDP (c-ares), the rest for the DoH fallback — a healthy
  // UDP answer takes milliseconds, so the split only matters when UDP is dead.
  const budget = timeoutMs ?? timeouts.dns;
  const resolver = new dns.Resolver({
    timeout: Math.max(250, Math.ceil(budget / 2)),
    tries: 1,
  });
  resolver.setServers(["8.8.8.8"]);
  try {
    await resolver.resolveNs(domain);
    return "registered";
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOTFOUND") return "available"; // NXDOMAIN
    if (code === "ENODATA") return "registered"; // name exists, no NS records
    if (code === "ESERVFAIL") return "servfail";
  }
  // No UDP verdict (timeout / refused / network) — ask over DoH; same rcodes.
  try {
    const msg = await dohWireQuery(domain, "NS", DOH_DEFAULT_CHAIN[0], Math.max(250, Math.floor(budget / 2)));
    if (msg.header?.rcode === 0) return "registered"; // NOERROR, with or without NS
    if (msg.header?.rcode === 3) return "available"; // NXDOMAIN
    if (msg.header?.rcode === 2) return "servfail";
  } catch {
    // DoH failed too
  }
  return "unknown";
}

/**
 * Resolve TXT records using Node's built-in dns module.
 * Unlike dns2 (UDP-only), this handles TCP fallback automatically,
 * avoiding truncation for domains with many TXT records.
 */
export async function resolveTxt(domain: string): Promise<string[]> {
  try {
    const chunks = await dns.resolveTxt(domain);
    return chunks.map((parts) => parts.join(""));
  } catch {
    return [];
  }
}

export interface MxAssessment {
  /** Real, deliverable mail hosts, sorted by priority (null-MX filtered out). */
  deliverableHosts: string[];
  /**
   * True when the domain publishes an RFC 7505 "null MX" (`MX 0 .`, which
   * node:dns returns as a single record with an empty-string exchange) and NO
   * real host — i.e. it explicitly declares it accepts no mail. This is a
   * DELIBERATE "undeliverable" signal, the opposite of a missing MX, and must
   * not be counted as a usable MX (the bug this replaced graded null-MX
   * domains like example.com as "deliverable A/100").
   */
  nullMx: boolean;
}

/**
 * Filter ALREADY-RESOLVED MX records down to real deliverable hosts — dropping
 * RFC 7505 null-MX entries (an empty or "." exchange, i.e. "this domain accepts
 * no mail"). For composites that already hold MX records from runDnsLookup and
 * must not count/emit a null MX as a real mail host (the bug that let
 * domain-report/full return mx_records:[""] and domain/vendor-risk report
 * "MX healthy" for example.com). Pure — no I/O.
 */
export function deliverableMxHosts(records: Array<{ exchange?: string | null }>): string[] {
  return records
    .map((r) => (r.exchange || "").replace(/\.$/, ""))
    .filter((h) => h.length > 0);
}

/**
 * Resolve a domain's MX and split real deliverable hosts from an RFC 7505 null
 * MX. Never throws — a lookup failure yields no hosts and nullMx=false.
 */
export async function assessMx(domain: string): Promise<MxAssessment> {
  try {
    const rows = await dns.resolveMx(domain);
    const deliverableHosts = rows
      .filter((r) => r.exchange && r.exchange !== ".")
      .sort((a, b) => a.priority - b.priority)
      .map((r) => r.exchange);
    // Records existed but none was a real host ⇒ the domain published a null MX.
    const nullMx = rows.length > 0 && deliverableHosts.length === 0;
    return { deliverableHosts, nullMx };
  } catch {
    return { deliverableHosts: [], nullMx: false };
  }
}

/**
 * True if the domain has any mail-relevant DNS presence — a REAL MX host or an
 * A/AAAA address (RFC 5321 implicit MX). A null MX does not count as an MX (it
 * is an explicit "no mail" declaration), so a null-MX domain with no address
 * has no mail infra. A domain with neither effectively does not exist for
 * email, so a message claiming to be from it is almost certainly spoofed.
 * Never throws — resolution failures resolve to false.
 */
export async function domainHasMailInfra(domain: string): Promise<boolean> {
  const [hasMx, hasAddr] = await Promise.all([
    assessMx(domain).then((a) => a.deliverableHosts.length > 0),
    dns.lookup(domain).then(() => true).catch(() => false),
  ]);
  return hasMx || hasAddr;
}
