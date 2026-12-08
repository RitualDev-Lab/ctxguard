import { stripTrailingSlashes } from "../utils/string.js";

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
  const cleaned = pool.map((u) => stripTrailingSlashes(u.trim())).filter(Boolean);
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

  const fastBase = config.fastUpstreamUrl
    ? stripTrailingSlashes(config.fastUpstreamUrl.trim())
    : undefined;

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

export type ProviderKind = "anthropic" | "openai" | "gemini" | "ollama";

export interface FallbackProviderTarget {
  provider: ProviderKind;
  upstreamUrl: string;
  model: string;
  apiKey?: string;
}

export interface CanonicalMessageTurn {
  role: "user" | "assistant";
  text: string;
}

export interface CanonicalSessionState {
  sessionId: string;
  systemPrompt: string;
  completedTools: string[];
  turns: CanonicalMessageTurn[];
  updatedAt: string;
}

export function isRetryableFailoverStatus(status: number): boolean {
  return status === 429 || (status >= 500 && status <= 599);
}

function extractTextFromBlocks(content: unknown): { text: string; tools: string[] } {
  if (typeof content === "string") return { text: content, tools: [] };
  if (!Array.isArray(content)) return { text: "", tools: [] };

  const texts: string[] = [];
  const tools: string[] = [];
  for (const part of content) {
    if (!part || typeof part !== "object") continue;
    const rec = part as Record<string, unknown>;
    if (rec.type === "text" && typeof rec.text === "string") {
      texts.push(rec.text);
    } else if (rec.type === "tool_use") {
      const name = typeof rec.name === "string" ? rec.name : "tool";
      tools.push(`called ${name}`);
    } else if (rec.type === "tool_result") {
      const raw = typeof rec.content === "string" ? rec.content : JSON.stringify(rec.content ?? "");
      tools.push(`result(${raw.slice(0, 120)})`);
    }
  }
  return { text: texts.join("\n"), tools };
}

/**
 * Extract a provider-neutral canonical compressed session snapshot from an aligned payload
 * so mid-session 429/5xx outages fail over smoothly without losing state or repeating tools.
 */
export function buildCanonicalSessionState(
  sessionId: string,
  body: Record<string, unknown>,
): CanonicalSessionState {
  let systemPrompt = "";
  if (typeof body.system === "string") {
    systemPrompt = body.system;
  } else if (Array.isArray(body.system)) {
    systemPrompt = body.system
      .map((b) =>
        b && typeof b === "object" && typeof (b as Record<string, unknown>).text === "string"
          ? String((b as Record<string, unknown>).text)
          : "",
      )
      .filter(Boolean)
      .join("\n");
  }

  const turns: CanonicalMessageTurn[] = [];
  const completedTools: string[] = [];
  const msgs = Array.isArray(body.messages) ? body.messages : [];
  for (const rawMsg of msgs) {
    if (!rawMsg || typeof rawMsg !== "object") continue;
    const msg = rawMsg as Record<string, unknown>;
    const roleRaw = String(msg.role ?? "user").toLowerCase();
    if (roleRaw === "system" && !systemPrompt && typeof msg.content === "string") {
      systemPrompt = msg.content;
      continue;
    }
    const { text, tools } = extractTextFromBlocks(msg.content);
    for (const t of tools) completedTools.push(t);
    const mergedText = [text, tools.length > 0 ? `[completed: ${tools.join("; ")}]` : ""]
      .filter(Boolean)
      .join("\n");
    if (mergedText) {
      turns.push({
        role: roleRaw === "assistant" ? "assistant" : "user",
        text: mergedText,
      });
    }
  }

  return {
    sessionId,
    systemPrompt,
    completedTools: completedTools.slice(-12),
    turns: turns.slice(-20),
    updatedAt: new Date().toISOString(),
  };
}

/**
 * Translate canonical compressed session state into an OpenAI, Gemini, Ollama, or Anthropic request.
 */
export function translateCanonicalToProvider(
  state: CanonicalSessionState,
  target: FallbackProviderTarget,
  originalStream = false,
): { path: string; body: Record<string, unknown>; extraHeaders: Record<string, string> } {
  const extraHeaders: Record<string, string> = {};
  if (target.apiKey) {
    if (target.provider === "anthropic") extraHeaders["x-api-key"] = target.apiKey;
    else if (target.provider === "openai") extraHeaders.authorization = `Bearer ${target.apiKey}`;
    else if (target.provider === "gemini") extraHeaders["x-goog-api-key"] = target.apiKey;
  }

  const continuityNote =
    state.completedTools.length > 0
      ? `\n\n[ctxguard failover continuity — already completed tool steps (do not repeat): ${state.completedTools.join(" | ")}]`
      : "";
  const sysText = `${state.systemPrompt}${continuityNote}`.trim();

  if (target.provider === "openai" || target.provider === "ollama") {
    const messages: Array<{ role: string; content: string }> = [];
    if (sysText) messages.push({ role: "system", content: sysText });
    for (const t of state.turns) {
      messages.push({ role: t.role, content: t.text });
    }
    return {
      path: target.provider === "ollama" ? "/api/chat" : "/v1/chat/completions",
      body: {
        model: target.model,
        messages,
        stream: originalStream,
      },
      extraHeaders,
    };
  }

  if (target.provider === "gemini") {
    const contents = state.turns.map((t) => ({
      role: t.role === "assistant" ? "model" : "user",
      parts: [{ text: t.text }],
    }));
    return {
      path: `/v1beta/models/${encodeURIComponent(target.model)}:generateContent`,
      body: {
        ...(sysText ? { system_instruction: { parts: [{ text: sysText }] } } : {}),
        contents,
      },
      extraHeaders,
    };
  }

  // Anthropic native fallback
  return {
    path: "/v1/messages",
    body: {
      model: target.model,
      max_tokens: 4096,
      ...(sysText ? { system: sysText } : {}),
      messages: state.turns.map((t) => ({ role: t.role, content: t.text })),
      stream: originalStream,
    },
    extraHeaders,
  };
}

/**
 * Normalize OpenAI/Gemini/Ollama JSON failover responses back to Anthropic `/v1/messages` envelope
 * when the downstream coding client originally invoked Anthropic Messages.
 */
export function normalizeFailoverResponseBody(
  provider: ProviderKind,
  rawJson: Record<string, unknown>,
  targetModel: string,
): Record<string, unknown> {
  if (provider === "anthropic") return rawJson;
  let text = "";
  if (provider === "openai") {
    const choices = rawJson.choices as Array<{ message?: { content?: string } }> | undefined;
    text = choices?.[0]?.message?.content ?? "";
  } else if (provider === "ollama") {
    const msg = rawJson.message as { content?: string } | undefined;
    text = msg?.content ?? String(rawJson.response ?? "");
  } else if (provider === "gemini") {
    const cands = rawJson.candidates as
      | Array<{ content?: { parts?: Array<{ text?: string }> } }>
      | undefined;
    text = cands?.[0]?.content?.parts?.[0]?.text ?? "";
  }
  return {
    id: `msg_ctxguard_failover_${Date.now()}`,
    type: "message",
    role: "assistant",
    model: targetModel,
    content: [{ type: "text", text }],
    stop_reason: "end_turn",
    usage: { input_tokens: 0, output_tokens: 0 },
  };
}
