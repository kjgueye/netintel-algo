import { ValidationError } from "./validators.js";
import { loadO200kCounter } from "../services/openai-vision.js";

// Input-token budgets for the flat-priced LLM text endpoints.
//
// WHY: a word/byte cap on `text` alone does not bound what a call costs us.
// /sentiment/analyze, /classify and /event-classify also put other caller
// fields (aspects, labels, posted_at, timezone) into the prompt, and those had
// no length limit: up to the 1 MB body limit, one $0.002 call could bill us
// ~100x its price (found by the 2026-12-28 council). The rule is the same as in
// openai-passthrough.ts: never forward caller text the cap did not count.
//
// Budgets are o200k tokens over EVERY caller string that reaches the prompt.
// That is the exact tokenizer for gpt-4o-mini (/classify). The Haiku endpoints
// have no local tokenizer, so there it is an approximation: assume Claude can
// count roughly a third more tokens for the same text.

/** Max length of one caller-supplied aspect name or category label. */
export const MAX_ASPECT_CHARS = 100;
export const MAX_LABEL_CHARS = 200;
/** Max length of the short date-context fields (ISO timestamp, IANA zone). */
export const MAX_CONTEXT_CHARS = 64;

export const INPUT_TOKEN_BUDGETS = {
  // Haiku at $0.002 / $0.005. The budgets limit the loss on a huge call, they do
  // not bring worst-case COGS under price: the 1,024-token output allowance alone
  // costs $0.005. That needs a cheaper model or a new price (owner's call).
  sentiment: 3000,
  textSummarize: 8000,
  // gpt-4o-mini at $0.005: worst case ~$0.003 (~60% of price).
  classify: 15500,
  // Haiku at $0.02, up to two attempts: worst case ~$0.014 (~70% of price).
  eventClassify: 4000,
} as const;

/**
 * Count in slices. The BPE merge is quadratic on a run with no word breaks: 50 KB
 * of one repeated letter took ~2 s of blocked event loop in one piece. Each cut
 * adds a few tokens at most, always in the over-counting direction.
 */
const COUNT_SLICE_CHARS = 1000;

/** Reject a caller field that is longer than it can sensibly be. */
export function assertFieldLength(value: string, maxChars: number, name: string): void {
  if (value.length > maxChars) {
    throw new ValidationError(`${name} is too long (${value.length} characters, max ${maxChars})`);
  }
}

/**
 * Throw an (uncharged) 400 when the caller's combined prompt text is over budget.
 * Call it after the byte cap, so the tokenizer never sees unbounded input.
 */
export async function assertInputBudget(parts: string[], budget: number): Promise<void> {
  const joined = parts.join("\n");
  let tokens: number;
  try {
    const count = await loadO200kCounter();
    tokens = 0;
    for (let i = 0; i < joined.length; i += COUNT_SLICE_CHARS) {
      tokens += count(joined.slice(i, i + COUNT_SLICE_CHARS));
    }
  } catch (err) {
    // Tokenizer unavailable: fall back to UTF-8 bytes, which can only over-count.
    // Ordinary short calls keep working and nothing oversized gets through.
    console.error("Input budget tokenizer unavailable, counting bytes:", err);
    tokens = Buffer.byteLength(joined, "utf8");
  }
  if (tokens > budget) {
    throw new ValidationError(
      `Input is too long: ${tokens} tokens (max ${budget}, roughly ${Math.round((budget * 0.75) / 100) * 100} English words). Shorten or split the text.`,
    );
  }
}
