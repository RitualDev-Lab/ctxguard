export interface StickyRouterConfig {
  primaryPool: string[];
  fastUpstreamUrl?: string;
  fastModel?: string;
}

export interface RouteDecision {
  tier: "primary" | "fast";
  upstreamUrl: string;
  targetModel?: string;
  reason: string;
}

/**
 * Deterministic FNV-1a 32-bit hash so a session always maps to the identical KV-cache node
 * without round-robin cache fragmentation.
 */
export function fnv1aHash(input: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

/**
 * Picks a deterministic sticky upstream node from `pool` for a given `sessionId`.
 */
export function pickStickyUpstream(sessionId: string, pool: string[]): string {
  const cleaned = pool.map((u) => u.trim().replace(/\/+$/, "")).filter(Boolean);
  if (cleaned.length === 0) return "https://api.anthropic.com";
  if (cleaned.length === 1) return cleaned[0];
  const idx = fnv1aHash(sessionId || "default") % cleaned.length;
  return cleaned[idx];
}

const FAST_TIER_RE =
  /\b(summarize|summary|triage|classify|classification|index|commit message|lint check|changelog)\b/i;

function extractUserIntentSample(body: Record<string, unknown>): string {
  const msgs = body.messages;
  if (!Array.isArray(msgs) || msgs.length === 0) return "";
  const last = msgs[msgs.length - 1];
  if (!last || typeof last !== "object") return "";
  const content = (last as Record<string, unknown>).content;
  if (typeof content === "string") return content.slice(0, 400);
  if (Array.isArray(content)) {
    return content
      .filter(
        (p) =>
          p && typeof p === "object" && typeof (p as Record<string, unknown>).text === "string",
      )
      .map((p) => String((p as Record<string, unknown>).text))
      .join(" ")
      .slice(0, 400);
  }
  return "";
}

/**
 * Resolves sticky KV-cache primary affinity vs. background fast/cheap model tiering.
 */
export function resolveCacheAwareRoute(
  sessionId: string,
  body: Record<string, unknown> | null,
  headers: Record<string, string | string[] | undefined>,
  config: StickyRouterConfig,
): RouteDecision {
  const primaryUrl = pickStickyUpstream(sessionId, config.primaryPool);
  const tierHeaderRaw = headers["x-ctxguard-tier"];
  const tierHeader = typeof tierHeaderRaw === "string" ? tierHeaderRaw.trim().toLowerCase() : "";

  const fastBase = config.fastUpstreamUrl?.trim().replace(/\/+$/, "");

  const metaTier =
    body && typeof body.metadata === "object" && body.metadata !== null
      ? String((body.metadata as Record<string, unknown>).ctxguard_tier ?? "").toLowerCase()
      : "";

  const hasExplicitFast = tierHeader === "fast" || metaTier === "fast";
  const hasExplicitPrimary = tierHeader === "primary" || metaTier === "primary";

  if (!hasExplicitPrimary && fastBase) {
    if (hasExplicitFast) {
      return {
        tier: "fast",
        upstreamUrl: fastBase,
        targetModel: config.fastModel,
        reason: "explicit_fast_tier",
      };
    }

    if (body) {
      const msgCount = Array.isArray(body.messages) ? body.messages.length : 0;
      const toolCount = Array.isArray(body.tools) ? body.tools.length : 0;
      const sample = extractUserIntentSample(body);
      // Lightweight single/2-turn classification, lint triage, or summarization without heavy coding tools
      if (msgCount <= 2 && toolCount === 0 && FAST_TIER_RE.test(sample)) {
        return {
          tier: "fast",
          upstreamUrl: fastBase,
          targetModel: config.fastModel,
          reason: "background_lightweight_task",
        };
      }
    }
  }

  return {
    tier: "primary",
    upstreamUrl: primaryUrl,
    reason: config.primaryPool.length > 1 ? "sticky_session_pool_affinity" : "sticky_primary",
  };
}
