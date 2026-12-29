import { Router, type Request, type Response } from "express";
import {
  Budget, TooComplexError, allowedPieces, deadRules, decidingRule, mergePieces, pieceDifference, subtract,
  ANY_ADDR, ANY_PORT, ANY_PROTO, TOKEN_BASE, TOKEN_END, V4_ALL, V4_AND_TOKENS, V4_END, V6_ALL, V6_BASE,
  type Box, type Interval, type Piece, type Rule,
} from "../services/rule-space.js";
import {
  FORMATS, RuleInputError, Tokens, parseCidr, parseRuleSet,
  type Direction, type Format, type ParseContext, type Unread,
} from "../services/rule-parsers.js";

export const firewallRulesRouter = Router();

// Before/after check of one firewall rule set. Deterministic, no upstream calls.
// Privacy: rules describe a customer's network. This path is on NO_BODY_CAPTURE
// in paid-call-logger.ts, and error MESSAGES here must never quote a rule.
// Billing: a rule set we cannot fully read is a 4xx, so it is never charged.

const MAX_LISTED = 25;

const SENSITIVE: Array<[number, string, 6 | 17]> = [
  [21, "FTP", 6], [22, "SSH", 6], [23, "Telnet", 6], [135, "Windows RPC", 6], [161, "SNMP", 17], [445, "SMB", 6],
  [1433, "SQL Server", 6], [1521, "Oracle", 6], [2375, "Docker API", 6], [2379, "etcd", 6], [3306, "MySQL", 6],
  [3389, "RDP", 6], [5432, "PostgreSQL", 6], [5900, "VNC", 6], [5985, "WinRM", 6], [6379, "Redis", 6],
  [6443, "Kubernetes API", 6], [9200, "Elasticsearch", 6], [11211, "Memcached", 6], [27017, "MongoDB", 6],
];

// ---- readable output -------------------------------------------------------

const PROTO_NAMES: Record<string, string> = { "1": "icmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "51": "ah", "58": "icmpv6", "89": "ospf", "132": "sctp" };
const same = (a: Interval, b: Interval): boolean => a[0] === b[0] && a[1] === b[1];

function v4(n: bigint): string {
  return [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 255n)).join(".");
}
function v6(n: bigint): string {
  const groups = Array.from({ length: 8 }, (_, i) => ((n >> BigInt(112 - i * 16)) & 0xffffn).toString(16)).join(":");
  // Collapse the longest run of zero groups.
  const run = [...groups.matchAll(/(?:^|:)0(?::0)+(?=:|$)/g)].sort((a, b) => b[0].length - a[0].length)[0];
  if (!run) return groups;
  return `${groups.slice(0, run.index)}::${groups.slice(run.index + run[0].length).replace(/^:/, "")}`;
}
function span(lo: bigint, hi: bigint, width: number, show: (n: bigint) => string): string {
  const size = hi - lo + 1n;
  if (size === 1n) return show(lo);
  if ((size & (size - 1n)) === 0n && lo % size === 0n) return `${show(lo)}/${width - (size.toString(2).length - 1)}`;
  return `${show(lo)}-${show(hi)}`;
}
function address(iv: Interval, tokens: Tokens): string {
  if (same(iv, ANY_ADDR)) return "any";
  if (same(iv, V4_ALL) || same(iv, V4_AND_TOKENS)) return "0.0.0.0/0";
  if (same(iv, V6_ALL)) return "::/0";
  const parts: string[] = [];
  if (iv[0] <= V4_END) parts.push(span(iv[0], iv[1] < V4_END ? iv[1] : V4_END, 32, v4));
  if (iv[0] >= TOKEN_BASE && iv[1] <= TOKEN_END) {
    parts.push(iv[0] === iv[1] ? (tokens.name(iv[0]) ?? "other groups or tags") : "other groups or tags");
  }
  if (iv[1] >= V6_BASE) {
    const lo = iv[0] > V6_BASE ? iv[0] : V6_BASE;
    parts.push(lo === V6_BASE && iv[1] === V6_ALL[1] ? "::/0" : span(lo - V6_BASE, iv[1] - V6_BASE, 128, v6));
  }
  return parts.join(" and ");
}
function port(iv: Interval, proto: Interval): string {
  if (same(iv, ANY_PORT)) return "any";
  if (same(proto, [1n, 1n]) || same(proto, [58n, 58n])) {
    const [t, c] = [iv[0] / 256n, iv[0] % 256n];
    if (iv[0] === iv[1]) return `type ${t} code ${c}`;
    if (c === 0n && iv[1] === iv[0] + 255n) return `type ${t}`;
    return `type/code ${t}/${c} to ${iv[1] / 256n}/${iv[1] % 256n}`;
  }
  return iv[0] === iv[1] ? String(iv[0]) : `${iv[0]}-${iv[1]}`;
}
function protocol(iv: Interval): string {
  if (same(iv, ANY_PROTO)) return "any";
  const n = (x: bigint): string => PROTO_NAMES[String(x)] ?? `protocol ${x}`;
  return iv[0] === iv[1] ? n(iv[0]) : `protocols ${iv[0]}-${iv[1]}`;
}

function describe(p: Piece, direction: string, tokens: Tokens) {
  const [proto, src, sport, dst, dport, state] = p.box;
  return {
    direction,
    protocol: protocol(proto),
    source: address(src, tokens),
    source_port: port(sport, proto),
    destination: address(dst, tokens),
    destination_port: port(dport, proto),
    connections: state[0] === 1n ? "replies only" : state[1] === 0n ? "new connections only" : "all",
  };
}

// ---- checks ----------------------------------------------------------------

const PRIVATE = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"].map((c) => parseCidr(c)!);
const WIDE_V4 = 1n << 24n; // a /8
const WIDE_V6 = 1n << 96n; // a /32

/** Does this source range take in a large slice of the public internet? */
function isPublicWide(iv: Interval, budget: Budget): boolean {
  if (iv[1] - (iv[0] > V6_BASE ? iv[0] : V6_BASE) + 1n >= WIDE_V6) return true;
  if (iv[0] > V4_END) return false;
  const only = (a: Interval): Box => [a, [0n, 0n], [0n, 0n], [0n, 0n], [0n, 0n], [0n, 0n]];
  const v4part: Interval = [iv[0], iv[1] < V4_END ? iv[1] : V4_END];
  return subtract([only(v4part)], PRIVATE.map(only), budget).some((b) => b[0][1] - b[0][0] + 1n >= WIDE_V4);
}

function exposures(pieces: Piece[], budget: Budget): Map<string, { service: string; port: string; rule: string }> {
  const out = new Map<string, { service: string; port: string; rule: string }>();
  for (const { box, rule } of pieces) {
    const [proto, src, , , dport, state] = box;
    if (state[0] !== 0n || !isPublicWide(src, budget)) continue;
    for (const [n, service, p] of SENSITIVE) {
      const key = `${n}/${p === 6 ? "tcp" : "udp"}`;
      const [bn, bp] = [BigInt(n), BigInt(p)];
      if (!out.has(key) && proto[0] <= bp && proto[1] >= bp && dport[0] <= bn && dport[1] >= bn) out.set(key, { service, port: key, rule: rule.id });
    }
  }
  return out;
}

const volume = (r: Rule): bigint => r.boxes.reduce((sum, b) => sum + b.reduce((v, [lo, hi]) => v * (hi - lo + 1n), 1n), 0n);

const ASSUMPTIONS: Record<Format, string[]> = {
  "cisco-acl": [
    "Checks the ACL text only. It does not know which interface or direction the ACL is applied to.",
    "Non-first fragments are not modelled.",
  ],
  "aws-security-group": [
    "Checks one security group. Other groups on the same instance, network ACLs and routes can change the result.",
    "Groups and prefix lists are compared by ID, not by the addresses in them.",
  ],
  "aws-network-acl": ["Network ACLs are stateless, so replies need their own rule. Security groups and routes are not checked."],
  "gcp-firewall": [
    "Checks VPC firewall rules only. Hierarchical and network firewall policies are not included.",
    "Source tags and service accounts are compared by name, not by the VMs that use them.",
  ],
  "azure-nsg": [
    "Checks one NSG. A second NSG on the subnet or network card can change the result.",
    "Azure's default rules are included. VirtualNetwork means the vnet_cidrs you sent; Internet means everything else.",
  ],
};

export interface CheckInput {
  format: Format;
  directions: Direction[];
  before?: unknown;
  after: unknown;
  vnetCidrs: string[];
  targets?: string[];
}
export type CheckResult = { unread: Array<Unread & { side: string }> } | { result: Record<string, unknown> };

export function checkRules(input: CheckInput): CheckResult {
  const budget = new Budget();
  const cloud = input.format !== "cisco-acl";
  const comparing = input.before !== undefined;
  const unread: Array<Unread & { side: string }> = [];
  const opened: Array<Record<string, unknown>> = [];
  const blocked: Array<Record<string, unknown>> = [];
  const dead: Array<Record<string, unknown>> = [];
  const exposed: Array<Record<string, unknown>> = [];
  const read = { before: 0, after: 0 };

  for (const direction of input.directions) {
    const tokens = new Tokens();
    const ctx: ParseContext = { direction, tokens, vnetCidrs: input.vnetCidrs, targets: input.targets };
    const after = parseRuleSet(input.format, input.after, ctx);
    const before = comparing ? parseRuleSet(input.format, input.before, ctx) : undefined;
    unread.push(...(before?.unread ?? []).map((u) => ({ side: "before", ...u })), ...after.unread.map((u) => ({ side: "after", ...u })));
    if (unread.length > 0) continue;
    read.after += after.rules.length;
    read.before += before?.rules.length ?? 0;
    const shown = cloud ? direction : "as applied";

    const nowAllowed = allowedPieces(after.rules, budget);
    const wasAllowed = before ? allowedPieces(before.rules, budget) : [];
    if (before) {
      for (const p of mergePieces(pieceDifference(nowAllowed, wasAllowed, budget))) {
        opened.push({ ...describe(p, shown, tokens), allowed_by: p.rule.id });
      }
      for (const p of mergePieces(pieceDifference(wasAllowed, nowAllowed, budget))) {
        blocked.push({
          ...describe(p, shown, tokens),
          previously_allowed_by: p.rule.id,
          // Only looked up for entries that will be shown; it scans every rule.
          ...(blocked.length < MAX_LISTED ? { now_blocked_by: decidingRule(after.rules, p.box)?.id ?? "no matching rule (default deny)" } : {}),
        });
      }
    }

    // Security group rules have no order, so put the widest first and call the rest redundant.
    const order = (rules: Rule[]): Rule[] =>
      input.format === "aws-security-group" ? [...rules].sort((a, b) => (volume(b) > volume(a) ? 1 : volume(b) < volume(a) ? -1 : 0)) : rules;
    const isDefault = (r: Rule): boolean => / \(Azure default\)$|^implied allow egress$/.test(r.id);
    const oldDead = new Set(before ? deadRules(order(before.rules), budget).map((d) => d.rule.key) : []);
    for (const d of deadRules(order(after.rules), budget)) {
      if (isDefault(d.rule)) continue;
      dead.push({
        direction: shown,
        rule: d.rule.id,
        covered_by: d.coveredBy.slice(0, 10).map((r) => r.id),
        opposite_action: d.conflicts,
        ...(before ? { new: !oldDead.has(d.rule.key) } : {}),
      });
    }

    if (direction === "inbound") {
      const old = exposures(wasAllowed, budget);
      for (const [key, e] of exposures(nowAllowed, budget)) {
        exposed.push({ ...e, ...(before ? { new: !old.has(key) } : {}) });
      }
    }
  }
  if (unread.length > 0) return { unread };

  const verdict = !comparing
    ? "audited"
    : opened.length && blocked.length ? "opens_and_blocks_traffic"
    : opened.length ? "opens_traffic"
    : blocked.length ? "blocks_traffic"
    : "no_traffic_change";
  const newlyExposed = exposed.filter((e) => e.new !== false);
  const newlyDead = dead.filter((d) => d.new !== false);
  const said: string[] = [];
  if (verdict === "no_traffic_change") said.push("This change does not alter what these rules allow or block.");
  if (opened.length) said.push(`Opens traffic that was blocked before (${opened.length} ${opened.length === 1 ? "range" : "ranges"}).`);
  if (blocked.length) said.push(`Blocks traffic that was allowed before (${blocked.length} ${blocked.length === 1 ? "range" : "ranges"}).`);
  if (newlyExposed.length) {
    said.push(`${newlyExposed.map((e) => `${e.service} (${e.port})`).join(", ")} ${comparing ? "becomes" : "is"} reachable from a large part of the internet${cloud ? "" : ", if this ACL faces it"}.`);
  }
  if (newlyDead.length) said.push(`${newlyDead.length} ${newlyDead.length === 1 ? "rule has" : "rules have"} no effect because other rules already cover ${newlyDead.length === 1 ? "it" : "them"}.`);
  if (said.length === 0) said.push("No unused rules, and no sensitive ports open to a large part of the internet.");

  return {
    result: {
      format: input.format,
      directions_checked: cloud ? input.directions : ["as applied"],
      verdict,
      summary: said.join(" "),
      opened: opened.slice(0, MAX_LISTED),
      opened_count: opened.length,
      blocked: blocked.slice(0, MAX_LISTED),
      blocked_count: blocked.length,
      internet_exposed: exposed,
      unused_rules: dead.slice(0, MAX_LISTED),
      unused_rules_count: dead.length,
      rules_read: comparing ? read : { after: read.after },
      assumptions: ASSUMPTIONS[input.format],
    },
  };
}

// ---- request handling ------------------------------------------------------

const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

/** Cloud rule sets may arrive as JSON text. Leave anything else alone. */
function decode(v: unknown): unknown {
  if (typeof v !== "string" || !/^\s*[[{]/.test(v)) return v;
  try {
    return JSON.parse(v);
  } catch {
    return v;
  }
}

function detectFormat(v: unknown): Format | undefined {
  if (typeof v === "string") return /\b(permit|deny)\b/i.test(v) ? "cisco-acl" : undefined;
  const top = isObj(v) ? v : undefined;
  const first = Array.isArray(v) ? v[0] : (["SecurityGroups", "NetworkAcls", "items"].map((k) => top?.[k]).find(Array.isArray) as unknown[] | undefined)?.[0] ?? v;
  if (!isObj(first)) return undefined;
  if ("IpPermissions" in first || "IpPermissionsEgress" in first) return "aws-security-group";
  if ("Entries" in first) return "aws-network-acl";
  if ("allowed" in first || "denied" in first) return "gcp-firewall";
  if ("securityRules" in first || "access" in first || isObj(first.properties)) return "azure-nsg";
  return undefined;
}

function sgHas(v: unknown, key: string): boolean {
  const g = isObj(v) && Array.isArray(v.SecurityGroups) ? v.SecurityGroups[0] : Array.isArray(v) ? v[0] : v;
  return isObj(g) && key in g;
}

const strings = (v: unknown, name: string): string[] | undefined => {
  if (v === undefined || v === null) return undefined;
  if (!Array.isArray(v) || !v.every((x) => typeof x === "string") || v.length > 200) throw new RuleInputError(`${name} must be a list of up to 200 text values.`);
  return v as string[];
};

firewallRulesRouter.post("/firewall-rules/check", (req: Request, res: Response) => {
  const body = isObj(req.body) ? req.body : {};
  try {
    const after = decode(body.after ?? body.proposed ?? body.rules);
    const before = decode(body.before ?? body.current) ?? undefined;
    if (after === undefined || after === null || after === "") {
      throw new RuleInputError("Send `after` (the rules to check) and, to compare a change, `before` (the rules in place now).");
    }
    const format = body.format ?? detectFormat(after);
    if (typeof format !== "string" || !(FORMATS as readonly string[]).includes(format)) {
      throw new RuleInputError(`Send \`format\` as one of: ${FORMATS.join(", ")}.`);
    }
    const wanted = body.direction ?? "both";
    if (wanted !== "both" && wanted !== "inbound" && wanted !== "outbound") throw new RuleInputError("direction must be inbound, outbound or both.");
    let directions: Direction[] = format === "cisco-acl" ? ["inbound"] : wanted === "both" ? ["inbound", "outbound"] : [wanted];
    if (format === "aws-security-group" && wanted === "both") {
      // A hand-written group may carry one side only. Skip a side only when BOTH versions lack it.
      const present = directions.filter((d) => [before, after].some((v) => sgHas(v, d === "inbound" ? "IpPermissions" : "IpPermissionsEgress")));
      if (present.length > 0) directions = present;
    }
    const out = checkRules({
      format: format as Format,
      directions,
      before,
      after,
      vnetCidrs: strings(body.vnet_cidrs, "vnet_cidrs") ?? [],
      targets: strings(body.target_tags, "target_tags"),
    });
    if ("unread" in out) {
      res.status(422).json({
        error: "Cannot tell. Some rules could not be read, so any verdict could be wrong. You were not charged. See `unread`.",
        verdict: "cannot_tell",
        unread: out.unread.slice(0, MAX_LISTED),
        unread_count: out.unread.length,
      });
      return;
    }
    res.json(out.result);
  } catch (err) {
    if (err instanceof RuleInputError) {
      res.status(400).json({ error: err.message });
    } else if (err instanceof TooComplexError) {
      res.status(422).json({
        error: "Cannot tell. These rules overlap in too many ways to check exactly. You were not charged. Send a smaller rule set.",
        verdict: "cannot_tell",
      });
    } else {
      // Never let a raw error out: it could quote the caller's rules.
      console.error("[firewall-rules] check failed:", err instanceof Error ? err.name : "unknown");
      res.status(500).json({ error: "The check failed on our side. You were not charged." });
    }
  }
});
