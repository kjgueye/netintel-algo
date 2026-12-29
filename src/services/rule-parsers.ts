// Turns one firewall rule set into the ordered Rule[] that rule-space.ts works on.
//
// THE RULE HERE: anything not fully understood is reported in `unread`, and the
// route refuses to give a verdict. A skipped rule would make the answer wrong in
// a way the caller cannot see.
import {
  ANY_ADDR, ANY_PORT, ANY_PROTO, ANY_STATE, TOKEN_BASE, TOKEN_END, V4_ALL, V4_AND_TOKENS, V4_END, V6_BASE, TooComplexError,
  type Box, type Interval, type Rule,
} from "./rule-space.js";

export const FORMATS = ["cisco-acl", "aws-security-group", "aws-network-acl", "gcp-firewall", "azure-nsg"] as const;
export type Format = (typeof FORMATS)[number];
export type Direction = "inbound" | "outbound";

export interface Unread {
  rule: string;
  reason: string;
}
export interface Parsed {
  rules: Rule[];
  unread: Unread[];
}
/** Names for group/tag references, shared by before and after so the same name compares equal. */
export class Tokens {
  private byName = new Map<string, bigint>();
  private names: string[] = [];
  get(name: string): Interval {
    let v = this.byName.get(name);
    if (v === undefined) {
      v = TOKEN_BASE + BigInt(this.names.length);
      this.byName.set(name, v);
      this.names.push(name);
    }
    return [v, v];
  }
  name(point: bigint): string | undefined {
    return this.names[Number(point - TOKEN_BASE)];
  }
}
export interface ParseContext {
  direction: Direction;
  tokens: Tokens;
  /** Azure: the VNet's address space (what the VirtualNetwork tag means). */
  vnetCidrs: string[];
  /** GCP: tags / service accounts on the VM being checked. */
  targets?: string[];
}
/** The caller must change the request; not a property of one rule. */
export class RuleInputError extends Error {}

const MAX_RULES = 500;
const MAX_WILDCARD_RANGES = 1024;
/** Across one rule set: keeps memory flat when every line has a scattered wildcard. */
const MAX_BOXES = 20_000;

class Unreadable extends Error {}
const no = (why: string): never => {
  throw new Unreadable(why);
};

// ---- addresses -------------------------------------------------------------

export function parseV4(s: string): bigint | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return undefined;
  let n = 0n;
  for (const o of m.slice(1)) {
    if (Number(o) > 255) return undefined;
    n = n * 256n + BigInt(o);
  }
  return n;
}

function parseV6(s: string): bigint | undefined {
  if (!/^[0-9a-f:]+$/i.test(s) || !s.includes(":")) return undefined;
  const halves = s.split("::");
  if (halves.length > 2) return undefined;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const gap = 8 - head.length - tail.length;
  if (halves.length === 1 ? gap !== 0 : gap < 1) return undefined;
  let n = 0n;
  for (const g of [...head, ...Array<string>(gap).fill("0"), ...tail]) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return undefined;
    n = (n << 16n) + BigInt(parseInt(g, 16));
  }
  return n;
}

/** CIDR or single address → interval. Host bits are masked off, as the platforms do. */
export function parseCidr(s: string): Interval | undefined {
  const m = /^([^/]+)(?:\/(\d{1,3}))?$/.exec(s.trim());
  if (!m) return undefined;
  const v4 = parseV4(m[1]);
  const v6 = v4 === undefined ? parseV6(m[1]) : undefined;
  const addr = v4 ?? v6;
  if (addr === undefined) return undefined;
  const width = v4 !== undefined ? 32 : 128;
  const len = m[2] === undefined ? width : Number(m[2]);
  if (len > width) return undefined;
  const size = 1n << BigInt(width - len);
  const lo = (addr / size) * size + (v4 !== undefined ? 0n : V6_BASE);
  return [lo, lo + size - 1n];
}

/** In cloud rules 0.0.0.0/0 also covers referenced groups, whose members have IPv4 addresses. */
function cloudCidr(s: unknown): Interval {
  const iv = typeof s === "string" ? parseCidr(s) : undefined;
  if (!iv) return no("address is not a valid CIDR");
  return iv[0] === 0n && iv[1] === V4_END ? V4_AND_TOKENS : iv;
}

function complement(ivs: Interval[]): Interval[] {
  const sorted = [...ivs].sort((a, b) => (a[0] < b[0] ? -1 : 1));
  const out: Interval[] = [];
  let next = ANY_ADDR[0];
  for (const [lo, hi] of sorted) {
    if (lo > next) out.push([next, lo - 1n]);
    if (hi + 1n > next) next = hi + 1n;
  }
  if (next <= ANY_ADDR[1]) out.push([next, ANY_ADDR[1]]);
  return out;
}

function wildcardRanges(addr: bigint, wild: bigint): Interval[] {
  let run = 0n;
  while (run < 32n && (wild >> run) & 1n) run++;
  const loose: bigint[] = [];
  for (let b = run; b < 32n; b++) if ((wild >> b) & 1n) loose.push(1n << b);
  if (2 ** loose.length > MAX_WILDCARD_RANGES) {
    const inverted = V4_END ^ wild;
    const looksLikeNetmask = (inverted & (inverted + 1n)) === 0n;
    return no(looksLikeNetmask
      ? "this looks like a subnet mask, but an ACL needs a wildcard mask (0.0.0.255, not 255.255.255.0)"
      : "wildcard mask matches too many separate ranges");
  }
  const base = addr & (V4_END ^ wild);
  let starts = [base];
  for (const bit of loose) starts = starts.flatMap((s) => [s, s + bit]);
  const size = (1n << run) - 1n;
  return starts.map((s): Interval => [s, s + size]).sort((a, b) => (a[0] < b[0] ? -1 : 1));
}

// ---- protocols and ports ---------------------------------------------------

const PROTO: Record<string, number> = {
  icmp: 1, igmp: 2, ipip: 4, ipinip: 4, tcp: 6, udp: 17, gre: 47, esp: 50, ah: 51, ahp: 51, icmpv6: 58, "icmp6": 58,
  eigrp: 88, ospf: 89, pim: 103, pcp: 108, vrrp: 112, sctp: 132,
};
const PORT_PROTOS = new Set([6, 17, 132]);

function protoNumber(s: string): number {
  const p = s.toLowerCase();
  if (p in PROTO) return PROTO[p];
  if (/^\d{1,3}$/.test(p) && Number(p) <= 255) return Number(p);
  return no("protocol not recognised");
}

function portRange(s: string): Interval {
  const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(s.trim());
  if (!m) return no("port is not a number or range");
  const lo = Number(m[1]);
  const hi = m[2] === undefined ? lo : Number(m[2]);
  if (hi > 65535 || lo > hi) return no("port range is invalid");
  return [BigInt(lo), BigInt(hi)];
}

const one = (n: number): Interval => [BigInt(n), BigInt(n)];

function boxes(proto: Interval[], src: Interval[], sport: Interval[], dst: Interval[], dport: Interval[], state: Interval = ANY_STATE): Box[] {
  const out: Box[] = [];
  for (const p of proto) for (const s of src) for (const sp of sport) for (const d of dst) for (const dp of dport) {
    if (out.length >= 4096) return no("rule expands to too many combinations");
    out.push([p, s, sp, d, dp, state]);
  }
  return out;
}

// ---- Cisco IOS / IOS-XE / NX-OS IPv4 ACLs ----------------------------------

const TCP_PORTS: Record<string, number> = {
  bgp: 179, chargen: 19, cmd: 514, daytime: 13, discard: 9, domain: 53, echo: 7, exec: 512, finger: 79, ftp: 21,
  "ftp-data": 20, gopher: 70, hostname: 101, ident: 113, irc: 194, klogin: 543, kshell: 544, login: 513, lpd: 515,
  nntp: 119, pop2: 109, pop3: 110, smtp: 25, sunrpc: 111, tacacs: 49, talk: 517, telnet: 23, time: 37, uucp: 540,
  whois: 43, www: 80,
};
const UDP_PORTS: Record<string, number> = {
  biff: 512, bootpc: 68, bootps: 67, discard: 9, dnsix: 195, domain: 53, echo: 7, isakmp: 500, "mobile-ip": 434,
  nameserver: 42, "netbios-dgm": 138, "netbios-ns": 137, "netbios-ss": 139, "non500-isakmp": 4500, ntp: 123, rip: 520,
  snmp: 161, snmptrap: 162, sunrpc: 111, syslog: 514, tacacs: 49, talk: 517, tftp: 69, time: 37, who: 513, xdmcp: 177,
};
const ICMP: Record<string, [number, number | null]> = {
  "echo-reply": [0, null], unreachable: [3, null], "net-unreachable": [3, 0], "host-unreachable": [3, 1],
  "port-unreachable": [3, 3], "packet-too-big": [3, 4], "administratively-prohibited": [3, 13], redirect: [5, null],
  echo: [8, null], "time-exceeded": [11, null], "ttl-exceeded": [11, 0], traceroute: [30, null],
};
const icmpRange = (type: number, code: number | null): Interval =>
  code === null ? [BigInt(type * 256), BigInt(type * 256 + 255)] : one(type * 256 + code);

function ciscoAddr(t: string[]): Interval[] {
  const w = t.shift();
  if (w === undefined) return no("address is missing");
  if (w === "any") return [V4_ALL];
  if (w === "host") {
    const a = parseV4(t.shift() ?? "");
    return a === undefined ? no("host address is invalid") : [[a, a]];
  }
  if (w === "object-group" || w === "addrgroup") return no("object groups are not supported; expand the group into plain lines");
  if (w.includes("/")) {
    const iv = parseCidr(w);
    return iv && iv[1] <= V4_END ? [iv] : no("address is invalid");
  }
  const a = parseV4(w);
  if (a === undefined) return no("address is not recognised");
  const wild = parseV4(t[0] ?? "");
  if (wild === undefined) return no("wildcard mask is missing");
  t.shift();
  return wildcardRanges(a, wild);
}

function ciscoPorts(t: string[], proto: number): Interval[] {
  const names = proto === 6 ? TCP_PORTS : UDP_PORTS;
  const port = (w: string | undefined): number | undefined => {
    if (w === undefined) return undefined;
    if (/^\d{1,5}$/.test(w)) return Number(w) <= 65535 ? Number(w) : undefined;
    return Object.hasOwn(names, w) ? names[w] : undefined;
  };
  const need = (): number => {
    const p = port(t.shift());
    return p === undefined ? no("port is not recognised") : p;
  };
  const op = t[0];
  if (op !== "eq" && op !== "neq" && op !== "gt" && op !== "lt" && op !== "range") return [ANY_PORT];
  t.shift();
  if (op === "range") {
    const [a, b] = [need(), need()];
    return a <= b ? [[BigInt(a), BigInt(b)]] : no("port range is backwards");
  }
  const first = need();
  if (op === "gt") return first === 65535 ? no("port range is empty") : [[BigInt(first + 1), 65535n]];
  if (op === "lt") return first === 0 ? no("port range is empty") : [[0n, BigInt(first - 1)]];
  const list = [first];
  while (port(t[0]) !== undefined) list.push(need());
  if (op === "eq") return list.map(one);
  if (list.length > 1) return no("neq with several ports is not supported");
  const out: Interval[] = [];
  if (first > 0) out.push([0n, BigInt(first - 1)]);
  if (first < 65535) out.push([BigInt(first + 1), 65535n]);
  return out;
}

function ciscoRule(words: string[], standard: boolean): { allow: boolean; boxes: Box[] } {
  const t = [...words];
  const action = t.shift();
  if (action !== "permit" && action !== "deny") return no("line does not start with permit or deny");
  const allow = action === "permit";
  const trailing = (): void => {
    while (t[0] === "log" || t[0] === "log-input") t.shift();
    if (t.length > 0) no("option is not supported by this checker");
  };
  if (standard) {
    // A standard ACL may give a bare address, meaning that one host.
    const bare = t.length > 0 && parseV4(t[0]) !== undefined && parseV4(t[1] ?? "") === undefined;
    const src: Interval[] = bare ? [parseCidr(t.shift()!)!] : ciscoAddr(t);
    trailing();
    return { allow, boxes: boxes([ANY_PROTO], src, [ANY_PORT], [V4_ALL], [ANY_PORT]) };
  }
  const word = t.shift();
  if (word === undefined) return no("protocol is missing");
  const proto = word === "ip" ? null : protoNumber(word);
  const hasPorts = proto === 6 || proto === 17;
  const src = ciscoAddr(t);
  const sport = hasPorts ? ciscoPorts(t, proto) : [ANY_PORT];
  const dst = ciscoAddr(t);
  let dport = hasPorts ? ciscoPorts(t, proto) : [ANY_PORT];
  let state = ANY_STATE;
  if (proto === 6 && t[0] === "established") {
    t.shift();
    state = [1n, 1n];
  }
  if (proto === 1 && t.length > 0 && !t[0].startsWith("log")) {
    const w = t.shift()!;
    if (Object.hasOwn(ICMP, w)) dport = [icmpRange(...ICMP[w])];
    else if (/^\d{1,3}$/.test(w) && Number(w) <= 255) {
      const code = /^\d{1,3}$/.test(t[0] ?? "") && Number(t[0]) <= 255 ? Number(t.shift()) : null;
      dport = [icmpRange(Number(w), code)];
    } else no("ICMP type is not recognised");
  }
  trailing();
  return { allow, boxes: boxes([proto === null ? ANY_PROTO : one(proto)], src, sport, dst, dport, state) };
}

function parseCisco(input: unknown): Parsed {
  if (typeof input !== "string") throw new RuleInputError("For cisco-acl, send each ACL as text.");
  const entries: Array<{ id: string; seq: number | null; words: string[] }> = [];
  const unread: Unread[] = [];
  const names = new Set<string>();
  let standard = false;
  input.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim().toLowerCase();
    if (line === "" || line.startsWith("!")) return;
    const id = `line ${i + 1}`;
    const w = line.split(/\s+/);
    const header = /^(?:ip|ipv4) access-list(?: (standard|extended))? (\S+)$/.exec(w.join(" "));
    if (header) {
      names.add(header[2]);
      standard = header[1] === "standard";
      return;
    }
    if (w[0] === "access-list" && w.length > 2) {
      names.add(w[1]);
      const n = Number(w[1]);
      standard = (n >= 1 && n <= 99) || (n >= 1300 && n <= 1999);
      w.splice(0, 2);
    }
    let seq: number | null = null;
    if (/^\d+$/.test(w[0])) seq = Number(w.shift());
    if (w[0] === "remark" || w.length === 0) return;
    entries.push({ id, seq, words: w });
  });
  if (names.size > 1) throw new RuleInputError("Send one ACL at a time. Several ACL names were found.");
  // IOS evaluates by sequence number, not by the order the text happens to be in.
  const numbered = entries.filter((e) => e.seq !== null);
  if (numbered.length > 0 && numbered.length < entries.length) {
    throw new RuleInputError("Either every ACL line has a sequence number or none does. The order is unclear otherwise.");
  }
  if (new Set(numbered.map((e) => e.seq)).size < numbered.length) {
    throw new RuleInputError("Two ACL lines have the same sequence number.");
  }
  if (numbered.length > 0) entries.sort((a, b) => a.seq! - b.seq!);
  const rules: Rule[] = [];
  for (const e of entries) {
    collect(rules, unread, e.id, e.words.join(" "), () => ciscoRule(e.words, standard));
  }
  if (rules.length + unread.length === 0) throw new RuleInputError("No ACL lines found. An empty ACL has no clear meaning on a Cisco interface.");
  return { rules, unread };
}

function collect(rules: Rule[], unread: Unread[], id: string, key: string, read: () => { allow: boolean; boxes: Box[] }): void {
  if (rules.length + unread.length >= MAX_RULES) throw new RuleInputError(`More than ${MAX_RULES} rules. Send a smaller rule set.`);
  try {
    const rule = { id, key, ...read() };
    if (rules.reduce((n, r) => n + r.boxes.length, rule.boxes.length) > MAX_BOXES) throw new TooComplexError();
    rules.push(rule);
  } catch (err) {
    if (!(err instanceof Unreadable)) throw err;
    unread.push({ rule: id, reason: err.message });
  }
}

// ---- cloud JSON helpers ----------------------------------------------------

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => v !== null && typeof v === "object" && !Array.isArray(v);
const list = (v: unknown): unknown[] => {
  if (v === undefined || v === null) return [];
  return Array.isArray(v) ? v : no("expected a list");
};
const label = (v: unknown, fallback: string): string =>
  typeof v === "string" || typeof v === "number" ? String(v).slice(0, 100) : fallback;

function json(input: unknown): unknown {
  if (typeof input !== "string") return input;
  try {
    return JSON.parse(input);
  } catch {
    throw new RuleInputError("The rule set is not valid JSON. Send the cloud CLI's JSON output.");
  }
}

/** Orient a cloud rule: the far side is the source inbound and the destination outbound. */
function cloudBoxes(ctx: ParseContext, proto: Interval, far: Interval[], ports: Interval[], near: Interval[] = [ANY_ADDR]): Box[] {
  return ctx.direction === "inbound"
    ? boxes([proto], far, [ANY_PORT], near, ports)
    : boxes([proto], near, [ANY_PORT], far, ports);
}

// ---- AWS -------------------------------------------------------------------

function single(input: unknown, wrapper: string, idKey: string, what: string): Obj {
  const v = json(input);
  const items = isObj(v) && Array.isArray(v[wrapper]) ? (v[wrapper] as unknown[]) : Array.isArray(v) ? v : [v];
  if (items.length !== 1) throw new RuleInputError(`Send exactly one ${what} (found ${items.length}).`);
  if (!isObj(items[0]) || !(idKey in items[0])) throw new RuleInputError(`This does not look like an ${what}. "${idKey}" is missing.`);
  return items[0];
}

function icmpFromTo(type: unknown, code: unknown): Interval {
  if (typeof type !== "number" || type === -1) return ANY_PORT;
  if (type < 0 || type > 255) return no("ICMP type is invalid");
  if (typeof code !== "number" || code === -1) return icmpRange(type, null);
  return code >= 0 && code <= 255 ? icmpRange(type, code) : no("ICMP code is invalid");
}

function parseAwsSg(input: unknown, ctx: ParseContext): Parsed {
  const key = ctx.direction === "inbound" ? "IpPermissions" : "IpPermissionsEgress";
  const sg = single(input, "SecurityGroups", key, "AWS security group");
  if (!Array.isArray(sg[key])) throw new RuleInputError(`"${key}" must be a list.`);
  const rules: Rule[] = [];
  const unread: Unread[] = [];
  (sg[key] as unknown[]).forEach((p, i) => {
    const base = `${key}[${i}]`;
    if (!isObj(p)) return void unread.push({ rule: base, reason: "rule is not an object" });
    const service = (): { proto: Interval; ports: Interval } => {
      const name = String(p.IpProtocol ?? "").toLowerCase();
      if (name === "-1") return { proto: ANY_PROTO, ports: ANY_PORT };
      const n = protoNumber(name);
      if (n === 1 || n === 58) return { proto: one(n), ports: icmpFromTo(p.FromPort, p.ToPort) };
      if (!PORT_PROTOS.has(n)) return { proto: one(n), ports: ANY_PORT };
      if (p.FromPort === -1 && p.ToPort === -1) return { proto: one(n), ports: ANY_PORT };
      if (typeof p.FromPort !== "number" || typeof p.ToPort !== "number") return no("FromPort or ToPort is missing");
      return { proto: one(n), ports: portRange(`${p.FromPort}-${p.ToPort}`) };
    };
    // One rule per source, because that is how AWS lists and revokes them.
    const sources: Array<{ name: string; get: () => Interval }> = [];
    const add = (field: string, prop: string, get: (v: unknown) => Interval): void => {
      let items: unknown[] = [];
      try {
        items = list(p[field]);
      } catch {
        unread.push({ rule: base, reason: `${field} is not a list` });
      }
      items.forEach((x) => {
        const v = isObj(x) ? x[prop] : undefined;
        sources.push({ name: label(v, "?"), get: () => (typeof v === "string" ? get(v) : no(`${field} entry is not recognised`)) });
      });
    };
    add("IpRanges", "CidrIp", cloudCidr);
    add("Ipv6Ranges", "CidrIpv6", cloudCidr);
    add("UserIdGroupPairs", "GroupId", (v) => ctx.tokens.get(String(v)));
    add("PrefixListIds", "PrefixListId", (v) => ctx.tokens.get(String(v)));
    if (sources.length === 0) unread.push({ rule: base, reason: "rule has no source or destination this checker can read" });
    for (const s of sources) {
      const portText = p.FromPort === undefined ? "" : ` ${p.FromPort}-${p.ToPort}`;
      const id = `${base} ${label(p.IpProtocol, "?")}${portText} ${s.name}`;
      collect(rules, unread, id, id.replace(/^\S+ /, ""), () => {
        const { proto, ports } = service();
        return { allow: true, boxes: cloudBoxes(ctx, proto, [s.get()], [ports]) };
      });
    }
  });
  return { rules, unread };
}

function parseAwsNacl(input: unknown, ctx: ParseContext): Parsed {
  const acl = single(input, "NetworkAcls", "Entries", "AWS network ACL");
  if (!Array.isArray(acl.Entries)) throw new RuleInputError('"Entries" must be a list.');
  const entries = (acl.Entries as unknown[]).map((e) => (isObj(e) ? e : {}));
  if (entries.some((e) => typeof e.Egress !== "boolean" || typeof e.RuleNumber !== "number")) {
    throw new RuleInputError("Every network ACL entry needs Egress and RuleNumber.");
  }
  const mine = entries.filter((e) => e.Egress === (ctx.direction === "outbound"));
  mine.sort((a, b) => (a.RuleNumber as number) - (b.RuleNumber as number));
  if (new Set(mine.map((e) => e.RuleNumber)).size < mine.length) {
    // The default pair 32767 (v4 and v6) is both deny-all, so its order is irrelevant.
    const dup = mine.filter((e, i) => mine.findIndex((x) => x.RuleNumber === e.RuleNumber) !== i);
    if (dup.some((e) => (e.RuleNumber as number) < 32767)) throw new RuleInputError("Two network ACL entries have the same RuleNumber.");
  }
  const rules: Rule[] = [];
  const unread: Unread[] = [];
  for (const e of mine) {
    const { RuleNumber, ...rest } = e;
    collect(rules, unread, `rule ${RuleNumber}`, stable(rest), () => {
      if (e.RuleAction !== "allow" && e.RuleAction !== "deny") return no("RuleAction must be allow or deny");
      const far = cloudCidr(e.CidrBlock ?? e.Ipv6CidrBlock);
      const name = String(e.Protocol ?? "").toLowerCase();
      if (name === "-1") return { allow: e.RuleAction === "allow", boxes: cloudBoxes(ctx, ANY_PROTO, [far], [ANY_PORT]) };
      const n = protoNumber(name);
      let ports = ANY_PORT;
      if (n === 1 || n === 58) {
        const t = isObj(e.IcmpTypeCode) ? e.IcmpTypeCode : no("IcmpTypeCode is missing");
        ports = icmpFromTo(t.Type, t.Code);
      } else if (n === 6 || n === 17) {
        const r = isObj(e.PortRange) ? e.PortRange : no("PortRange is missing");
        ports = portRange(`${r.From}-${r.To}`);
      }
      return { allow: e.RuleAction === "allow", boxes: cloudBoxes(ctx, one(n), [far], [ports]) };
    });
  }
  return { rules, unread };
}

const stable = (v: unknown): string =>
  JSON.stringify(v, (_k, x) => (isObj(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1))) : x));

// ---- Google Cloud ----------------------------------------------------------

function parseGcp(input: unknown, ctx: ParseContext): Parsed {
  const v = json(input);
  const items = Array.isArray(v) ? v : isObj(v) && Array.isArray(v.items) ? (v.items as unknown[]) : [v];
  if (!items.every((r) => isObj(r) && ("allowed" in r || "denied" in r))) {
    throw new RuleInputError("Send the JSON from `gcloud compute firewall-rules list --format=json`. Each rule needs allowed or denied.");
  }
  const all = items as Obj[];
  if (new Set(all.map((r) => r.network).filter(Boolean)).size > 1) {
    throw new RuleInputError("These rules belong to more than one VPC network. Send one network at a time.");
  }
  const want = ctx.direction === "inbound" ? "INGRESS" : "EGRESS";
  if (all.some((r) => r.direction !== undefined && r.direction !== "INGRESS" && r.direction !== "EGRESS")) {
    throw new RuleInputError("direction must be INGRESS or EGRESS.");
  }
  if (all.some((r) => r.priority !== undefined && typeof r.priority !== "number")) throw new RuleInputError("priority must be a number.");
  const targetsOf = (r: Obj): string[] =>
    [r.targetTags, r.targetServiceAccounts].flatMap((t) => {
      if (t === undefined || t === null) return [];
      if (!Array.isArray(t) || !t.every((x) => typeof x === "string")) throw new RuleInputError("targetTags must be a list of names.");
      return t as string[];
    });
  const mine = all.filter((r) => (r.direction ?? "INGRESS") === want && r.disabled !== true);
  if (!ctx.targets && mine.some((r) => targetsOf(r).length > 0)) {
    throw new RuleInputError(
      "Some of these rules only apply to VMs with certain tags. Send `target_tags` with the tags and service account of the VM you are checking ([] for a VM with none).",
    );
  }
  const applies = mine.filter((r) => {
    const t = targetsOf(r);
    return t.length === 0 || t.some((x) => ctx.targets!.includes(x));
  });
  // Lower number first; at the same priority a deny beats an allow.
  const prio = (r: Obj): number => (r.priority as number | undefined) ?? 1000;
  applies.sort((a, b) => prio(a) - prio(b) || Number("allowed" in a) - Number("allowed" in b));
  const rules: Rule[] = [];
  const unread: Unread[] = [];
  applies.forEach((r, i) => {
    const { id: _id, creationTimestamp: _c, selfLink: _s, description: _d, ...rest } = r;
    collect(rules, unread, label(r.name, `rule ${i + 1}`), stable(rest), () => {
      if ("allowed" in r && "denied" in r) return no("rule has both allowed and denied");
      const strings = (x: unknown): string[] => list(x).map((s) => (typeof s === "string" ? s : no("expected text")));
      const src = [
        ...strings(r.sourceRanges).map(cloudCidr),
        ...[...strings(r.sourceTags), ...strings(r.sourceServiceAccounts)].map((t) => ctx.tokens.get(t)),
      ];
      const dst = strings(r.destinationRanges).map(cloudCidr);
      const inbound = want === "INGRESS";
      const srcFinal = src.length > 0 ? src : [inbound ? V4_AND_TOKENS : ANY_ADDR];
      const dstFinal = dst.length > 0 ? dst : [inbound ? ANY_ADDR : V4_AND_TOKENS];
      const out: Box[] = [];
      const services = list(r.allowed ?? r.denied);
      if (services.length === 0) return no("rule lists no protocols");
      for (const s of services) {
        if (!isObj(s) || typeof s.IPProtocol !== "string") return no("IPProtocol is missing");
        const ports = strings(s.ports).map(portRange);
        const everything = s.IPProtocol.toLowerCase() === "all";
        const n = everything ? null : protoNumber(s.IPProtocol);
        if (ports.length > 0 && (n === null || !PORT_PROTOS.has(n))) return no("ports given for a protocol that has none");
        out.push(...boxes([n === null ? ANY_PROTO : one(n)], srcFinal, [ANY_PORT], dstFinal, ports.length > 0 ? ports : [ANY_PORT]));
      }
      return { allow: "allowed" in r, boxes: out };
    });
  });
  // Google's implied egress rule allows everything; the implied ingress rule denies.
  if (want === "EGRESS") {
    rules.push({ id: "implied allow egress", key: "implied allow egress", allow: true, boxes: boxes([ANY_PROTO], [ANY_ADDR], [ANY_PORT], [ANY_ADDR], [ANY_PORT]) });
  }
  return { rules, unread };
}

// ---- Azure -----------------------------------------------------------------

const AZURE_LB: Interval = parseCidr("168.63.129.16/32")!;

function parseAzure(input: unknown, ctx: ParseContext): Parsed {
  if (ctx.vnetCidrs.length === 0) {
    throw new RuleInputError(
      "For azure-nsg, send `vnet_cidrs`: the VNet's address space plus any peered or on-premises ranges. Azure's default rules allow that traffic, so the answer depends on it.",
    );
  }
  const vnet = ctx.vnetCidrs.map((c) => {
    const iv = parseCidr(c);
    if (!iv) throw new RuleInputError("vnet_cidrs contains an invalid CIDR.");
    return iv;
  });
  const v = json(input);
  const body = isObj(v) && isObj(v.properties) ? v.properties : v;
  const raw = Array.isArray(body) ? body : isObj(body) ? body.securityRules : undefined;
  if (!Array.isArray(raw) || !raw.every(isObj)) {
    throw new RuleInputError("Send the JSON from `az network nsg show`, or its securityRules list.");
  }
  // ARM nests the fields under `properties`; the CLI flattens them.
  const all = (raw as Obj[]).map((r) => (isObj(r.properties) ? { name: r.name, ...r.properties } : r) as Obj);
  const want = ctx.direction === "inbound" ? "inbound" : "outbound";
  if (all.some((r) => typeof r.priority !== "number" || !/^(in|out)bound$/i.test(String(r.direction)))) {
    throw new RuleInputError("Every NSG rule needs priority and direction (Inbound or Outbound).");
  }
  // Defaults (65000+) are added below, so the answer is the same whether or not they were sent.
  const mine = all.filter((r) => String(r.direction).toLowerCase() === want && (r.priority as number) < 65000);
  mine.sort((a, b) => (a.priority as number) - (b.priority as number));
  if (new Set(mine.map((r) => r.priority)).size < mine.length) {
    throw new RuleInputError("Two NSG rules in the same direction have the same priority.");
  }
  const addr = (s: string): Interval[] => {
    const l = s.trim().toLowerCase();
    if (l === "*" || l === "any" || l === "0.0.0.0/0") return [ANY_ADDR];
    if (l === "virtualnetwork") return vnet;
    if (l === "internet") return complement(vnet);
    if (l === "azureloadbalancer") return [AZURE_LB];
    const cidr = parseCidr(s);
    if (cidr) return [cidr];
    return /^[a-z][a-z0-9_.-]*$/i.test(s.trim()) ? [ctx.tokens.get(s.trim())] : no("address is not recognised");
  };
  const pick = (r: Obj, singular: string, plural: string): string[] => {
    const many = list(r[plural]);
    const values = many.length > 0 ? many : r[singular] === undefined || r[singular] === null || r[singular] === "" ? [] : [r[singular]];
    return values.map((x) => (typeof x === "string" || typeof x === "number" ? String(x) : no(`${singular} is not text`)));
  };
  const side = (r: Obj, which: "source" | "destination"): Interval[] => {
    const groups = list(r[`${which}ApplicationSecurityGroups`]);
    const out = pick(r, `${which}AddressPrefix`, `${which}AddressPrefixes`).flatMap(addr);
    for (const g of groups) out.push(isObj(g) && typeof g.id === "string" ? ctx.tokens.get(g.id) : no("application security group is not recognised"));
    return out.length > 0 ? out : no(`${which} address is missing`);
  };
  const ports = (r: Obj, which: "source" | "destination"): Interval[] => {
    const out = pick(r, `${which}PortRange`, `${which}PortRanges`).map((p) => (p.trim() === "*" ? ANY_PORT : portRange(p)));
    return out.length > 0 ? out : no(`${which} port is missing`);
  };
  const rules: Rule[] = [];
  const unread: Unread[] = [];
  for (const r of mine) {
    const { id: _id, etag: _e, provisioningState: _p, description: _d, priority: _pr, resourceGroup: _rg, type: _t, ...rest } = r;
    collect(rules, unread, label(r.name, `priority ${r.priority}`), stable(rest), () => {
      const access = String(r.access).toLowerCase();
      if (access !== "allow" && access !== "deny") return no("access must be Allow or Deny");
      const p = String(r.protocol ?? "").toLowerCase();
      const proto = p === "*" || p === "any" ? ANY_PROTO : one(protoNumber(p));
      const hasPorts = proto === ANY_PROTO || PORT_PROTOS.has(Number(proto[0]));
      return {
        allow: access === "allow",
        boxes: boxes([proto], side(r, "source"), hasPorts ? ports(r, "source") : [ANY_PORT], side(r, "destination"), hasPorts ? ports(r, "destination") : [ANY_PORT]),
      };
    });
  }
  const dflt = (id: string, src: Interval[], dst: Interval[]): void => {
    rules.push({ id, key: id, allow: true, boxes: boxes([ANY_PROTO], src, [ANY_PORT], dst, [ANY_PORT]) });
  };
  if (want === "inbound") {
    dflt("AllowVnetInBound (Azure default)", vnet, vnet);
    dflt("AllowAzureLoadBalancerInBound (Azure default)", [AZURE_LB], [ANY_ADDR]);
  } else {
    dflt("AllowVnetOutBound (Azure default)", vnet, vnet);
    dflt("AllowInternetOutBound (Azure default)", [ANY_ADDR], complement(vnet));
  }
  return { rules, unread };
}

// ---- entry -----------------------------------------------------------------

export function parseRuleSet(format: Format, input: unknown, ctx: ParseContext): Parsed {
  let parsed: Parsed;
  try {
    parsed = {
      "cisco-acl": () => parseCisco(input),
      "aws-security-group": () => parseAwsSg(input, ctx),
      "aws-network-acl": () => parseAwsNacl(input, ctx),
      "gcp-firewall": () => parseGcp(input, ctx),
      "azure-nsg": () => parseAzure(input, ctx),
    }[format]();
  } catch (err) {
    if (err instanceof Unreadable) throw new RuleInputError(err.message);
    throw err;
  }
  parsed.unread.push(...orderingRisk(parsed.rules));
  return parsed;
}

const isToken = (iv: Interval): boolean => iv[0] >= TOKEN_BASE && iv[1] <= TOKEN_END;
const coversTokens = (iv: Interval): boolean => iv[0] <= TOKEN_BASE && iv[1] >= TOKEN_END;

/**
 * We know a group or tag by name, not by its members' addresses. That is fine in
 * an allow-only set (we can only over-report). It is NOT fine next to a deny on
 * specific addresses: the member may be inside the denied range, and we would
 * call blocked traffic allowed. Refuse those.
 */
function orderingRisk(rules: Rule[]): Unread[] {
  const named = rules.filter((r) => r.boxes.some((b) => isToken(b[1]) || isToken(b[3])));
  if (named.length === 0) return [];
  const narrowDeny = rules.some((r) => !r.allow && r.boxes.some((b) => !coversTokens(b[1]) || !coversTokens(b[3])));
  if (!narrowDeny) return [];
  return named.map((r) => ({
    rule: r.id,
    reason: "uses a group or tag whose addresses are unknown, and another rule denies specific addresses, so the result depends on who is in it",
  }));
}
