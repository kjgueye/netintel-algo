// Provider-agnostic image generation. v1 ships ONE provider (OpenAI), but the
// route talks only to the ImageProvider interface, so Stability / Gemini /
// Replicate / fal can be added later by writing another class and a case in
// getImageProvider() — no change to src/routes/ai-image-assets.ts.
//
// Why OpenAI for v1: the project already calls third-party APIs over plain
// fetch (no extra SDK to add) and its image models follow brand/style prompts
// well. The original DALL·E 3 design returned an expiring hosted URL; the GPT
// Image models return base64, which the route wraps as a data: URI (no expiry).

/** What the route asks a provider to render. */
export interface ImageGenRequest {
  /** Final, already-optimized prompt (the route does prompt engineering upstream). */
  prompt: string;
  /** Provider-native size string, e.g. "1024x1024". Produced by the route from aspect ratio. */
  size: string;
  /** "standard" in v1. Bounded so the flat price clears margin. */
  quality: string;
  /** Hard wall-clock cap for the provider HTTP call. */
  timeoutMs: number;
}

/** Normalized result handed back to the route, provider-independent. */
export interface ImageGenResult {
  /** Hosted image URL. May expire — see provider notes. */
  imageUrl: string;
  /** Provider's rewritten prompt, if it exposes one (DALL·E 3 does). */
  revisedPrompt?: string;
  /** Exact model id used. */
  model: string;
  /** Provider key, e.g. "openai". */
  provider: string;
  /**
   * Provider-reported token usage (GPT Image models bill image output as tokens).
   * Absent when the provider omits it — cost then logs as unknown, never 0.
   */
  usage?: { inputTokens: number; outputTokens: number };
}

/**
 * Provider failure carrying the HTTP status the route should surface.
 *  - 400  → caller's fault (content-policy rejection, bad request). Not retriable.
 *  - 503  → provider not configured (missing API key).
 *  - 502/504 → upstream/transport error or timeout. `retriable` flags transient ones.
 */
export class ImageProviderError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly retriable: boolean = false,
  ) {
    super(message);
    this.name = "ImageProviderError";
  }
}

export interface ImageProvider {
  readonly name: string;
  readonly model: string;
  generate(req: ImageGenRequest): Promise<ImageGenResult>;
}

// --- OpenAI (GPT Image) -----------------------------------------------------

const OPENAI_IMAGES_URL = "https://api.openai.com/v1/images/generations";

// Heuristics for mapping a provider 400 to "your request was rejected by policy"
// vs. a generic bad-request. Kept loose; OpenAI's wording varies.
const POLICY_RE = /content policy|safety system|safety guidelines|rejected|moderation|not allowed|violat/i;

// Map our public quality value to the GPT Image scale (low|medium|high).
// "medium" is the v1 default (the route caps quality at it): ~$0.044/image on
// gpt-image-2.6-flare at 1024x1024 (1,449 output tokens at $30/MTok, measured
// 2026-12-07), well under the $0.25 flat price. "high" is not reachable in v1.
function mapQuality(q: string): "low" | "medium" | "high" {
  const v = (q || "").toLowerCase();
  if (v === "low") return "low";
  if (v === "high" || v === "hd") return "high";
  return "medium"; // "standard" and anything else
}

class OpenAIImageProvider implements ImageProvider {
  readonly name = "openai";
  // OpenAI shut gpt-image-1 down on 2026-10-23 and gpt-image-1-mini/1.5 on
  // 2026-12-01; the route answered a retriable 502 until 2026-12-07. Default is
  // gpt-image-2.6-flare (OpenAI: "fast image generation"). Same request shape:
  // sizes 1024x1024/1536x1024/1024x1536, quality low|medium|high, returns
  // b64_json PNG, no revised_prompt. Overridable via OPENAI_IMAGE_MODEL.
  readonly model = process.env.OPENAI_IMAGE_MODEL || "gpt-image-2.6-flare";

  async generate(req: ImageGenRequest): Promise<ImageGenResult> {
    const apiKey = process.env.OPENAI_API_KEY;
    if (!apiKey) {
      // No key → the endpoint genuinely cannot produce an image; image
      // generation can't degrade gracefully the way enrichment endpoints do.
      throw new ImageProviderError("Image generation is not configured", 503, false);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), req.timeoutMs);

    let res: globalThis.Response;
    // The body (a base64 PNG — the bulk of the transfer) is read under the SAME
    // deadline as the headers; the timer used to be cleared as soon as the headers
    // arrived, so a body that stalled afterwards outlived req.timeoutMs.
    let text: string;
    try {
      res = await fetch(OPENAI_IMAGES_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model: this.model,
          prompt: req.prompt,
          n: 1,
          size: req.size,
          quality: mapQuality(req.quality),
          // GPT Image models always return base64; they reject response_format.
        }),
        signal: controller.signal,
      });
      text = await res.text();
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        throw new ImageProviderError("Image provider timed out", 504, true);
      }
      throw new ImageProviderError("Image provider request failed", 502, true);
    } finally {
      clearTimeout(timer);
    }

    if (!res.ok) {
      let detail = "";
      try {
        const body = JSON.parse(text) as { error?: { message?: string } };
        detail = body?.error?.message ?? "";
      } catch {
        /* non-JSON error body — ignore */
      }
      // A policy rejection is the caller's request being disallowed → 400.
      if (res.status === 400 && POLICY_RE.test(detail)) {
        throw new ImageProviderError(
          "Image request was rejected by the provider's content policy",
          400,
          false,
        );
      }
      if (res.status === 401 || res.status === 403) {
        throw new ImageProviderError("Image generation is not configured", 503, false);
      }
      // The model itself is gone (OpenAI retired it). Retrying cannot help, so
      // say so instead of the generic retriable 502 agents saw for six weeks
      // after gpt-image-1 was shut down.
      if ((res.status === 400 || res.status === 404) && /does not exist|model_not_found|has been deprecated|shut down/i.test(detail)) {
        throw new ImageProviderError("Image model is unavailable", 503, false);
      }
      // 429 / 5xx / other → transient upstream error.
      throw new ImageProviderError("Image provider error", 502, true);
    }

    // JSON.parse throws the same SyntaxError res.json() used to on a non-JSON body.
    const data = JSON.parse(text) as {
      data?: Array<{ url?: string; b64_json?: string; revised_prompt?: string }>;
      usage?: { input_tokens?: number; output_tokens?: number };
    };
    const item = data?.data?.[0];
    // GPT Image models return b64_json; older models may return a hosted url. Prefer
    // a hosted url if present, else wrap the base64 PNG as a self-contained data
    // URI (no expiry — agents can use or decode it directly).
    const imageUrl = item?.url
      ? item.url
      : item?.b64_json
        ? `data:image/png;base64,${item.b64_json}`
        : undefined;
    if (!imageUrl) {
      throw new ImageProviderError("Image provider returned no image", 502, true);
    }
    return {
      imageUrl,
      revisedPrompt: item?.revised_prompt,
      model: this.model,
      provider: this.name,
      ...(typeof data?.usage?.input_tokens === "number" && typeof data?.usage?.output_tokens === "number"
        ? { usage: { inputTokens: data.usage.input_tokens, outputTokens: data.usage.output_tokens } }
        : {}),
    };
  }
}

/** Names a caller may pass in `provider` (and the IMAGE_PROVIDER env default). */
export const SUPPORTED_IMAGE_PROVIDERS = ["openai"] as const;

/**
 * Resolve an ImageProvider by name. Falls back to IMAGE_PROVIDER env, then
 * "openai". Throws a 400 ImageProviderError on an unknown name so the route can
 * surface a clear message.
 */
export function getImageProvider(name?: string): ImageProvider {
  const key = (name || process.env.IMAGE_PROVIDER || "openai").trim().toLowerCase();
  switch (key) {
    case "openai":
      return new OpenAIImageProvider();
    default:
      throw new ImageProviderError(
        `Unknown image provider "${key}". Supported: ${SUPPORTED_IMAGE_PROVIDERS.join(", ")}.`,
        400,
        false,
      );
  }
}
