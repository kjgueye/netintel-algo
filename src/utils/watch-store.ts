// Per-caller state for the "what changed since my last check?" endpoints
// (/web/monitor, /domain/watch). Contract: WATCH-BATCH-HANDOFF.md.
//
// Privacy: only sha256(namespace) is ever stored — never the raw payer wallet.
// Targets are public URLs/domains and snapshots are normalised public page text
// or DNS state; no request headers, caller IP or UA ever reach this table.
//
// Same two-backend shape as miss-log-store.ts: Postgres when DATABASE_URL is
// set (dynamic import("pg"), Pool max 2, lazy additive init), else an in-memory
// Map (dev + tests; the routes add finding `state_volatile` for it).

import { createHash } from "node:crypto";
import type { Request } from "express";
import { ValidationError } from "./validators.js";
import { extractPayerFromRequest } from "../paid-call-logger.js";

export type WatchKind = "web" | "domain";

export interface WatchNamespace {
  namespace: string | null;
  source: "payer+watch_id" | "payer" | "watch_id" | "none";
}

export interface WatchRecord {
  key: string;
  kind: WatchKind;
  namespace_hash: string;
  target: string;
  content_hash: string;
  snapshot: string;
  meta: Record<string, unknown>;
  checks: number;
  first_seen: string;
  fetched_at: string;
}

export type WatchPut = Omit<WatchRecord, "checks" | "first_seen"> & { checks?: number; first_seen?: string };

export interface WatchStore {
  init(): Promise<void>;
  get(key: string): Promise<WatchRecord | null>;
  /** Upsert. Bumps `checks` unless an explicit `checks` is given (reset/baseline). */
  put(rec: WatchPut): Promise<void>;
  /** Unchanged check: checks+1, fetched_at. */
  touch(key: string, fetchedAt: string): Promise<void>;
  countTargets(namespaceHash: string, kind: WatchKind): Promise<number>;
  delete(key: string): Promise<void>;
  describe(): string;
}

export const WATCH_LIMITS = { maxTargetsPerNamespace: 500, maxSnapshotBytes: 100_000, ttlDays: 90 };

const WATCH_ID_RE = /^[A-Za-z0-9_.:-]{1,64}$/;

const sha256 = (s: string): string => createHash("sha256").update(s).digest("hex");

/** Empty/absent → undefined; anything not matching ^[A-Za-z0-9_.:-]{1,64}$ → ValidationError. */
export function validateWatchId(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  const s = typeof raw === "number" && Number.isFinite(raw) ? String(raw) : raw;
  if (typeof s !== "string") {
    throw new ValidationError("watch_id must be a string of 1-64 characters from A-Z a-z 0-9 _ . : -");
  }
  const t = s.trim();
  if (t === "") return undefined;
  if (!WATCH_ID_RE.test(t)) {
    throw new ValidationError(
      "watch_id must be 1-64 characters from A-Z a-z 0-9 _ . : - (e.g. watch_id=eia-daily)",
    );
  }
  return t;
}

/**
 * payer + watch_id → `payer:<addr>|wid:<id>`; payer only → `payer:<addr>`;
 * watch_id only (Solana payloads carry no `authorization.from`) → `wid:<id>`;
 * neither → null (stateless: every call is a baseline).
 */
export function resolveWatchNamespace(req: Request, watchId: string | undefined): WatchNamespace {
  const payer = extractPayerFromRequest(req)?.toLowerCase() || null;
  if (payer && watchId) return { namespace: `payer:${payer}|wid:${watchId}`, source: "payer+watch_id" };
  if (payer) return { namespace: `payer:${payer}`, source: "payer" };
  if (watchId) return { namespace: `wid:${watchId}`, source: "watch_id" };
  return { namespace: null, source: "none" };
}

export function watchKey(kind: WatchKind, namespace: string, target: string): string {
  return sha256(`${kind}\n${namespace}\n${target}`);
}

/** What is stored in place of the raw namespace (which contains the wallet). */
export function namespaceHash(namespace: string): string {
  return sha256(namespace);
}

class MemoryWatchStore implements WatchStore {
  private readonly rows = new Map<string, WatchRecord>();

  async init(): Promise<void> {}

  async get(key: string): Promise<WatchRecord | null> {
    const r = this.rows.get(key);
    return r ? { ...r, meta: { ...r.meta } } : null;
  }

  async put(rec: WatchPut): Promise<void> {
    const prev = this.rows.get(rec.key);
    this.rows.set(rec.key, {
      ...rec,
      meta: { ...rec.meta },
      checks: rec.checks ?? (prev ? prev.checks + 1 : 1),
      first_seen: rec.first_seen ?? prev?.first_seen ?? rec.fetched_at,
    });
  }

  async touch(key: string, fetchedAt: string): Promise<void> {
    const r = this.rows.get(key);
    if (r) this.rows.set(key, { ...r, checks: r.checks + 1, fetched_at: fetchedAt });
  }

  async countTargets(nsHash: string, kind: WatchKind): Promise<number> {
    let n = 0;
    for (const r of this.rows.values()) if (r.namespace_hash === nsHash && r.kind === kind) n++;
    return n;
  }

  async delete(key: string): Promise<void> {
    this.rows.delete(key);
  }

  describe(): string {
    return "memory (volatile — no DATABASE_URL; lost on restart)";
  }
}

class PostgresWatchStore implements WatchStore {
  private pool: any;
  private ready: Promise<void> | null = null;
  private puts = 0;

  constructor(private readonly connectionString: string) {}

  init(): Promise<void> {
    if (!this.ready) {
      this.ready = (async () => {
        const pg: any = await import("pg");
        const Pool = pg.default?.Pool ?? pg.Pool;
        this.pool = new Pool({ connectionString: this.connectionString, max: 2 });
        await this.pool.query(`
          CREATE TABLE IF NOT EXISTS watch_snapshots (
            key            TEXT PRIMARY KEY,
            kind           TEXT        NOT NULL,
            namespace_hash TEXT        NOT NULL,
            target         TEXT        NOT NULL,
            content_hash   TEXT        NOT NULL,
            snapshot       TEXT        NOT NULL,
            meta           JSONB       NOT NULL DEFAULT '{}'::jsonb,
            checks         INTEGER     NOT NULL DEFAULT 1,
            first_seen     TIMESTAMPTZ NOT NULL,
            fetched_at     TIMESTAMPTZ NOT NULL
          )
        `);
        await this.pool.query(
          `CREATE INDEX IF NOT EXISTS idx_watch_snapshots_ns_kind ON watch_snapshots (namespace_hash, kind)`,
        );
        await this.pool.query(
          `CREATE INDEX IF NOT EXISTS idx_watch_snapshots_fetched_at ON watch_snapshots (fetched_at)`,
        );
      })();
      // A failed init must not poison every later call — retry next time.
      this.ready.catch(() => {
        this.ready = null;
      });
    }
    return this.ready;
  }

  async get(key: string): Promise<WatchRecord | null> {
    await this.init();
    const { rows } = await this.pool.query(
      `SELECT key, kind, namespace_hash, target, content_hash, snapshot, meta, checks, first_seen, fetched_at
         FROM watch_snapshots WHERE key = $1`,
      [key],
    );
    const r = rows[0];
    if (!r) return null;
    return {
      key: r.key,
      kind: r.kind,
      namespace_hash: r.namespace_hash,
      target: r.target,
      content_hash: r.content_hash,
      snapshot: r.snapshot,
      meta: r.meta ?? {},
      checks: Number(r.checks),
      // Same second-precision form the routes write (`…:16Z`, not `…:16.000Z`) so
      // first_seen / previous_fetched_at never change shape between backends.
      first_seen: new Date(r.first_seen).toISOString().replace(/\.\d{3}Z$/, "Z"),
      fetched_at: new Date(r.fetched_at).toISOString().replace(/\.\d{3}Z$/, "Z"),
    };
  }

  async put(rec: WatchPut): Promise<void> {
    await this.init();
    await this.pool.query(
      `INSERT INTO watch_snapshots
         (key, kind, namespace_hash, target, content_hash, snapshot, meta, checks, first_seen, fetched_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,COALESCE($8::int, 1),COALESCE($9::timestamptz, $10::timestamptz),$10::timestamptz)
       ON CONFLICT (key) DO UPDATE SET
         content_hash = EXCLUDED.content_hash,
         snapshot     = EXCLUDED.snapshot,
         meta         = EXCLUDED.meta,
         target       = EXCLUDED.target,
         checks       = COALESCE($8::int, watch_snapshots.checks + 1),
         first_seen   = COALESCE($9::timestamptz, watch_snapshots.first_seen),
         fetched_at   = EXCLUDED.fetched_at`,
      [
        rec.key,
        rec.kind,
        rec.namespace_hash,
        rec.target,
        rec.content_hash,
        rec.snapshot,
        JSON.stringify(rec.meta ?? {}),
        rec.checks ?? null,
        rec.first_seen ?? null,
        rec.fetched_at,
      ],
    );
    // Lazy TTL sweep — every 50th put; failure never matters to the caller.
    if (++this.puts % 50 === 0) {
      this.pool
        .query(`DELETE FROM watch_snapshots WHERE fetched_at < now() - interval '${WATCH_LIMITS.ttlDays} days'`)
        .catch(() => {});
    }
  }

  async touch(key: string, fetchedAt: string): Promise<void> {
    await this.init();
    await this.pool.query(
      `UPDATE watch_snapshots SET checks = checks + 1, fetched_at = $2::timestamptz WHERE key = $1`,
      [key, fetchedAt],
    );
  }

  async countTargets(nsHash: string, kind: WatchKind): Promise<number> {
    await this.init();
    const { rows } = await this.pool.query(
      `SELECT count(*)::int AS n FROM watch_snapshots WHERE namespace_hash = $1 AND kind = $2`,
      [nsHash, kind],
    );
    return Number(rows[0]?.n ?? 0);
  }

  async delete(key: string): Promise<void> {
    await this.init();
    await this.pool.query(`DELETE FROM watch_snapshots WHERE key = $1`, [key]);
  }

  describe(): string {
    return "postgres (durable, table: watch_snapshots)";
  }
}

export function createWatchStore(env: NodeJS.ProcessEnv = process.env): WatchStore {
  if (env.DATABASE_URL) return new PostgresWatchStore(env.DATABASE_URL);
  return new MemoryWatchStore();
}
