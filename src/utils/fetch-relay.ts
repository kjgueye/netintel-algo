// Client for our second egress: a Cloudflare Worker (scripts/fetch-relay-worker.js)
// that performs one hop from Cloudflare's network and streams the bytes back. It
// plugs into safeFetch as a transport, so every hop is still SSRF-checked here
// first and redirects stay manual.
//
// Wire format: POST {url, method, headers, timeout_ms} with X-Relay-Secret →
// 200 + the source's body, with its real status in x-relay-status and its headers
// base64-JSON in x-relay-headers. ANY other wrapper answer is the relay's own
// problem, never the source's, so it throws RelayFailure instead of reaching the
// route (pacedFetch falls back to the direct path).
//
// FETCH_RELAY_SECRET goes only to FETCH_RELAY_URL. Unset either variable and the
// service runs on the direct path alone.

import { isTimeoutError, type FetchResponse, type FetchTransport } from "./safe-fetch.js";

export interface RelayConfig {
  url: string;
  secret: string;
}

export function relayConfig(env: NodeJS.ProcessEnv = process.env): RelayConfig | null {
  const url = env.FETCH_RELAY_URL?.trim();
  const secret = env.FETCH_RELAY_SECRET?.trim();
  if (!url || !secret || !url.startsWith("https://")) return null;
  return { url, secret };
}

export class RelayFailure extends Error {
  /** outage = the relay itself is unusable; false = it could not serve this one target. */
  constructor(
    message: string,
    public readonly outage: boolean,
  ) {
    super(message);
    this.name = "RelayFailure";
  }
}

// Workers decode the body before streaming it, so these no longer describe what we read.
const DROPPED_HEADERS = new Set(["content-encoding", "content-length", "transfer-encoding"]);

function decodeHeaders(b64: string | null): Headers {
  const out = new Headers();
  if (!b64) return out;
  try {
    const parsed = JSON.parse(Buffer.from(b64, "base64").toString("utf8")) as Record<string, string>;
    for (const [k, v] of Object.entries(parsed)) {
      if (DROPPED_HEADERS.has(k.toLowerCase())) continue;
      try {
        out.set(k, v);
      } catch {
        // A header value the source got wrong: skip that one, keep the response.
      }
    }
  } catch {
    // Unreadable header blob: the status and body are still good.
  }
  return out;
}

export function makeRelayTransport(cfg: RelayConfig, timeoutMs: number): FetchTransport {
  return async (url, init) => {
    let resp: FetchResponse;
    try {
      resp = await fetch(cfg.url, {
        method: "POST",
        headers: { "content-type": "application/json", "x-relay-secret": cfg.secret },
        body: JSON.stringify({ url, method: init.method, headers: init.headers, timeout_ms: timeoutMs }),
        signal: init.signal,
      });
    } catch (err) {
      if (isTimeoutError(err)) throw err; // the route's own deadline, not a relay fault
      throw new RelayFailure(`relay unreachable: ${(err as Error)?.message ?? "unknown"}`, true);
    }

    const relayed = resp.headers.get("x-relay-status");
    if (resp.status !== 200 || !relayed) {
      const perTarget =
        resp.status === 403 || (resp.status === 502 && (resp.headers.get("content-type") ?? "").includes("json"));
      resp.body?.cancel?.().catch(() => {});
      throw new RelayFailure(`relay answered HTTP ${resp.status}`, !perTarget);
    }

    const status = Number(relayed);
    return {
      status,
      ok: status >= 200 && status < 300,
      url,
      headers: decodeHeaders(resp.headers.get("x-relay-headers")),
      body: resp.body,
      arrayBuffer: () => resp.arrayBuffer(),
    } as unknown as FetchResponse;
  };
}
