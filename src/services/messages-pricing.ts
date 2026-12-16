import { pricing, timeouts } from "../config.js";
import { paidAccepts, type HTTPRequestContext, type PaymentOption } from "../accepts.js";

// /messages PRICED BY THE OUTPUT ROOM THE CALLER ASKS FOR (decided 2026-12-12).
//
// x402 settles one amount, fixed BEFORE the model runs, so "pay for the tokens
// you actually used" is impossible here. What we can do is price the CEILING the
// caller requests: the `max_tokens` in the body picks a tier, the 402 quotes that
// tier, and the handler sends Claude exactly that ceiling. The payment middleware
// resolves `accepts[].price` per request when it is a function (DynamicPrice —
// same mechanism as the OpenAI-compat gateway, src/services/gateway-pricing.ts)
// on BOTH the unpaid 402 and the paid path, so a payment built from a cheaper
// quote cannot unlock a bigger tier: the requirement it must match is rebuilt
// from the paid request's own body.
//
// Every tier must keep its worst case at or below 80% of its price (owner rule).
// Worst case = the full input budget (tokenBudgetForCharCap(24000) = 8,000
// tokens) plus the tier's full output, at Sonnet 4.6's $3 / $15 per MTok
// (re-checked on Anthropic's pricing page 2026-12-12):
//   up to 1,024 → $0.0394 vs $0.06 (66%)   up to 4,096 → $0.0854 vs $0.15 (57%)
//   up to 2,048 → $0.0547 vs $0.08 (68%)   up to 8,192 → $0.1469 vs $0.25 (59%)
// tests/messages-pricing.test.ts recomputes this from llm-cost.ts and fails if a
// price or tier change breaks the rule. ($0.06 for 2,048 was rejected: 91%.)
//
// Each tier also has its own upstream deadline (timeouts.messages*), because an
// 8,192-token answer takes minutes, not seconds. Every deadline stays well inside
// the 300 s a signed x402 payment is valid for (the middleware's default
// maxTimeoutSeconds): we settle AFTER the reply, so the payment must still be
// valid by then.

export interface MessagesTier {
  /** Highest max_tokens this tier covers. */
  maxTokens: number;
  price: string;
  /** Key into `timeouts` (read at call time, so tests can shorten it). */
  timeoutKey: "messages" | "messages2k" | "messages4k" | "messages8k";
}

export const MESSAGES_TIERS: readonly MessagesTier[] = [
  { maxTokens: 1024, price: pricing.messages, timeoutKey: "messages" },
  { maxTokens: 2048, price: pricing.messages2k, timeoutKey: "messages2k" },
  { maxTokens: 4096, price: pricing.messages4k, timeoutKey: "messages4k" },
  { maxTokens: 8192, price: pricing.messages8k, timeoutKey: "messages8k" },
];

/** Used when max_tokens is missing or not a positive number. */
export const MESSAGES_DEFAULT_MAX_TOKENS = MESSAGES_TIERS[0].maxTokens;
/** Larger requests are clamped to this (and charged the top tier). */
export const MESSAGES_HARD_MAX_TOKENS = MESSAGES_TIERS[MESSAGES_TIERS.length - 1].maxTokens;
/** Total characters across all message content + system, ~24 KB. */
export const MESSAGES_MAX_INPUT_CHARS = 24000;

export const MESSAGES_PRICE_MIN = MESSAGES_TIERS[0].price;
export const MESSAGES_PRICE_MAX = MESSAGES_TIERS[MESSAGES_TIERS.length - 1].price;

/** The max_tokens actually sent to Claude for a requested value. */
export function clampMaxTokens(input: unknown): number {
  const n = Number(input);
  if (!Number.isFinite(n) || n <= 0) return MESSAGES_DEFAULT_MAX_TOKENS;
  return Math.min(MESSAGES_HARD_MAX_TOKENS, Math.floor(n));
}

/** The tier covering an already-clamped max_tokens. */
export function messagesTierFor(maxTokens: number): MessagesTier {
  return MESSAGES_TIERS.find((t) => maxTokens <= t.maxTokens) ?? MESSAGES_TIERS[MESSAGES_TIERS.length - 1];
}

function requestedMaxTokens(body: unknown): unknown {
  return body && typeof body === "object" && !Array.isArray(body)
    ? (body as Record<string, unknown>).max_tokens
    : undefined;
}

/**
 * The price for a parsed request body. Never throws: the middleware builds a 402
 * for every unpaid request, including malformed ones and bodiless probes, and
 * those get the default tier.
 */
export function messagesPriceForBody(body: unknown): string {
  return messagesTierFor(clampMaxTokens(requestedMaxTokens(body))).price;
}

/** Upstream deadline (ms) for a clamped max_tokens. */
export function messagesTimeoutMs(maxTokens: number): number {
  return timeouts[messagesTierFor(maxTokens).timeoutKey];
}

/** "$0.06 up to 1,024 output tokens (default), $0.08 up to 2,048, …" */
export const MESSAGES_PRICE_NOTE =
  MESSAGES_TIERS.map(
    (t, i) => `${t.price} up to ${t.maxTokens.toLocaleString("en-US")}${i === 0 ? " output tokens (default)" : ""}`,
  ).join(", ") + ", set by the max_tokens you send. POST unpaid for an exact quote.";

/** DynamicPrice callback: reads the parsed body the express adapter exposes. */
function dynamicMessagesPrice(context: HTTPRequestContext): string {
  return messagesPriceForBody(context.adapter.getBody?.());
}

export interface MessagesPaymentOption extends Omit<PaymentOption, "price" | "amount"> {
  price: (context: HTTPRequestContext) => string;
  amount?: string;
  /** Static price facts for discovery builders, which cannot call `price`. */
  priceDisplay: string;
  priceMin: string;
  priceMax: string;
  priceModel: "tiered";
}

/**
 * The /messages `accepts` array: one entry per rail exactly as paidAccepts()
 * declares them (never re-declare rails here), with the price replaced by the
 * per-request callback plus static min/max/display fields for discovery.
 */
export function messagesAccepts(): MessagesPaymentOption[] {
  return paidAccepts(MESSAGES_PRICE_MIN).map((a) => ({
    ...a,
    price: dynamicMessagesPrice,
    priceDisplay: MESSAGES_PRICE_NOTE,
    priceMin: MESSAGES_PRICE_MIN,
    priceMax: MESSAGES_PRICE_MAX,
    priceModel: "tiered" as const,
  }));
}
