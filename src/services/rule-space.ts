// Exact packet-space arithmetic for firewall rules. Pure functions, no I/O.
//
// A rule matches a set of 6-dimensional boxes. Allowed traffic is computed by
// first-match box subtraction, so "what does this edit open?" is a set
// difference over EVERY packet, not a comparison of rule text or a sample.
//
// Dimensions: protocol, source, source port, destination, destination port, and
// connection state (0 = new connection, 1 = reply, for Cisco `established`).
// ICMP type/code is carried in the destination-port dimension as type*256+code.

export type Interval = readonly [bigint, bigint];
export type Box = readonly [Interval, Interval, Interval, Interval, Interval, Interval];

export const V4_END = (1n << 32n) - 1n;
/** Group/tag references get one point each, between the v4 and v6 ranges. */
export const TOKEN_BASE = 1n << 32n;
export const TOKEN_END = TOKEN_BASE + (1n << 20n) - 1n;
export const V6_BASE = TOKEN_END + 1n;
export const V6_END = V6_BASE + (1n << 128n) - 1n;

export const ANY_ADDR: Interval = [0n, V6_END];
export const V4_ALL: Interval = [0n, V4_END];
/** 0.0.0.0/0 in a cloud rule also covers referenced groups: members have IPv4 addresses. */
export const V4_AND_TOKENS: Interval = [0n, TOKEN_END];
export const V6_ALL: Interval = [V6_BASE, V6_END];
export const ANY_PORT: Interval = [0n, 65535n];
export const ANY_PROTO: Interval = [0n, 255n];
export const ANY_STATE: Interval = [0n, 1n];

export interface Rule {
  /** What the caller calls it: a line number, sequence, rule name or rule number. */
  id: string;
  allow: boolean;
  boxes: Box[];
  /** Comparison key, so a dead rule that already existed is not reported as new. */
  key: string;
}

/** Too large or too fragmented to answer exactly. Callers must refuse, not guess. */
export class TooComplexError extends Error {}

const MAX_STEPS = 1_000_000;
const MAX_PIECES = 5_000;

export class Budget {
  private steps = 0;
  step(): void {
    if (++this.steps > MAX_STEPS) throw new TooComplexError();
  }
  pieces(n: number): void {
    if (n > MAX_PIECES) throw new TooComplexError();
  }
}

export function intersects(a: Box, b: Box): boolean {
  for (let d = 0; d < 6; d++) if (a[d][0] > b[d][1] || b[d][0] > a[d][1]) return false;
  return true;
}

/** a − b as disjoint boxes. */
function subtractOne(a: Box, b: Box): Box[] {
  const out: Box[] = [];
  const cur = [...a] as Interval[];
  for (let d = 0; d < 6; d++) {
    const [lo, hi] = cur[d];
    const [blo, bhi] = b[d];
    if (lo < blo) {
      const p = [...cur];
      p[d] = [lo, blo - 1n];
      out.push(p as unknown as Box);
    }
    if (hi > bhi) {
      const p = [...cur];
      p[d] = [bhi + 1n, hi];
      out.push(p as unknown as Box);
    }
    cur[d] = [lo > blo ? lo : blo, hi < bhi ? hi : bhi];
  }
  return out;
}

export function subtract(from: Box[], minus: Box[], budget: Budget): Box[] {
  let left = from;
  for (const m of minus) {
    if (left.length === 0) return left;
    const next: Box[] = [];
    for (const piece of left) {
      budget.step();
      if (intersects(piece, m)) next.push(...subtractOne(piece, m));
      else next.push(piece);
    }
    budget.pieces(next.length);
    left = next;
  }
  return left;
}

export interface Piece {
  box: Box;
  rule: Rule;
}

/** Traffic each allow rule lets through that no earlier rule decided first. */
export function allowedPieces(rules: Rule[], budget: Budget): Piece[] {
  const earlier: Box[] = [];
  const out: Piece[] = [];
  for (const rule of rules) {
    if (rule.allow) {
      for (const box of subtract(rule.boxes, earlier, budget)) out.push({ box, rule });
      budget.pieces(out.length);
    }
    earlier.push(...rule.boxes);
  }
  return out;
}

export function pieceDifference(a: Piece[], b: Piece[], budget: Budget): Piece[] {
  const minus = b.map((p) => p.box);
  const out: Piece[] = [];
  for (const p of a) {
    for (const box of subtract([p.box], minus, budget)) out.push({ box, rule: p.rule });
    budget.pieces(out.length);
  }
  return out;
}

/** First rule that decides any packet in this box, if one does. */
export function decidingRule(rules: Rule[], box: Box): Rule | undefined {
  return rules.find((r) => r.boxes.some((b) => intersects(b, box)));
}

export interface DeadRule {
  rule: Rule;
  coveredBy: Rule[];
  /** True when a covering rule does the opposite, i.e. this rule's intent is defeated. */
  conflicts: boolean;
}

export function deadRules(rules: Rule[], budget: Budget): DeadRule[] {
  const out: DeadRule[] = [];
  rules.forEach((rule, i) => {
    let left = rule.boxes;
    const coveredBy: Rule[] = [];
    for (let j = 0; j < i && left.length > 0; j++) {
      const hit = rules[j].boxes.some((b) => left.some((l) => (budget.step(), intersects(l, b))));
      if (!hit) continue;
      coveredBy.push(rules[j]);
      left = subtract(left, rules[j].boxes, budget);
    }
    if (left.length === 0 && coveredBy.length > 0) {
      out.push({ rule, coveredBy, conflicts: coveredBy.some((r) => r.allow !== rule.allow) });
    }
  });
  return out;
}

/** Join boxes that differ in one dimension and touch there. Output size only; same set. */
export function mergePieces(pieces: Piece[]): Piece[] {
  let cur = pieces;
  for (let changed = true; changed; ) {
    changed = false;
    for (let d = 0; d < 6; d++) {
      const groups = new Map<string, Piece[]>();
      for (const p of cur) {
        const key = p.rule.id + "|" + p.box.map((iv, k) => (k === d ? "*" : `${iv[0]}-${iv[1]}`)).join("|");
        const g = groups.get(key);
        if (g) g.push(p);
        else groups.set(key, [p]);
      }
      const next: Piece[] = [];
      for (const g of groups.values()) {
        g.sort((x, y) => (x.box[d][0] < y.box[d][0] ? -1 : 1));
        let last = g[0];
        for (const p of g.slice(1)) {
          if (p.box[d][0] <= last.box[d][1] + 1n) {
            const b = [...last.box] as Interval[];
            b[d] = [last.box[d][0], p.box[d][1] > last.box[d][1] ? p.box[d][1] : last.box[d][1]];
            last = { box: b as unknown as Box, rule: last.rule };
            changed = true;
          } else {
            next.push(last);
            last = p;
          }
        }
        next.push(last);
      }
      cur = next;
    }
  }
  return cur;
}
