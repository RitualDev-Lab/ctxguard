import crypto from "node:crypto";
import { compactLogText, estimateTokens, foldJsonText } from "../core/ts-fallback.js";
import { inspectAndSanitizePromptInjection } from "../security/dlp.js";
import { redactSecrets } from "../security/redact.js";
import { applySlidingHistoryWindow } from "./history-window.js";
import { type VisionGuardCounters, guardVisionContentPart } from "./vision-guard.js";

export interface PrefixAlignStats {
  raw_tokens: number;
  kept_tokens: number;
  saved_tokens: number;
  redactions_count: number;
  redacted_types: string[];
  breakpoints_injected: number;
  tools_sorted: number;
  folded_blocks: number;
  images_scanned: number;
  images_deduped: number;
  exif_bytes_stripped: number;
  oversized_images: number;
  tombstoned_blocks: number;
  history_tokens_reclaimed: number;
  firewall_triggers: number;
  zero_width_stripped: number;
  system_hash: string;
  tools_hash: string;
}

export interface AlignedPayloadResult {
  body: Record<string, unknown>;
  stats: PrefixAlignStats;
}

export interface ProviderUsageMetrics {
  input_tokens: number;
  output_tokens: number;
  cache_read_input_tokens: number;
  cache_creation_input_tokens: number;
}

export interface PrefixFingerprint {
  system_hash: string;
  tools_hash: string;
  seen_turns: number;
}

const FOLD_THRESHOLD_CHARS = 4500;

function foldOversizedText(raw: string, maxTokens = 900): string {
  const trimmed = raw.trimStart();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      JSON.parse(raw);
      return foldJsonText(raw, maxTokens).output;
    } catch {
      // Fall through to log compaction.
    }
  }
  return compactLogText(raw, maxTokens).output;
}

function getToolSortKey(tool: unknown): string {
  if (!tool || typeof tool !== "object") return "";
  const rec = tool as Record<string, unknown>;
  if (typeof rec.name === "string") return rec.name;
  const fn = rec.function;
  if (fn && typeof fn === "object" && typeof (fn as Record<string, unknown>).name === "string") {
    return String((fn as Record<string, unknown>).name);
  }
  return JSON.stringify(rec);
}

function sha256Short(val: unknown): string {
  return crypto
    .createHash("sha256")
    .update(JSON.stringify(val ?? ""))
    .digest("hex")
    .slice(0, 16);
}

function processTextWithSecurity(
  text: string,
  enableRedact: boolean,
  isToolOutput: boolean,
  counters: {
    redactions: number;
    types: Set<string>;
    folded: number;
    firewallTriggers: number;
    zeroWidthStripped: number;
  },
): string {
  let current = text;
  if (enableRedact) {
    const rep = redactSecrets(current);
    counters.redactions += rep.redactions_count;
    for (const t of rep.redacted_types) counters.types.add(t);
    current = rep.text;
  }
  if (isToolOutput) {
    const fw = inspectAndSanitizePromptInjection(current);
    counters.zeroWidthStripped += fw.zero_width_stripped;
    if (fw.injection_detected) counters.firewallTriggers += 1;
    current = fw.text;
    if (current.length > FOLD_THRESHOLD_CHARS) {
      current = foldOversizedText(current);
      counters.folded += 1;
    }
  }
  return current;
}

/**
 * Extracts Anthropic or OpenAI usage counters from a parsed JSON chunk or non-streaming body.
 */
export function extractUsageFromPayload(
  obj: Record<string, unknown>,
  acc: ProviderUsageMetrics,
): void {
  const topUsage = obj.usage as Record<string, unknown> | undefined;
  const msgObj = obj.message as Record<string, unknown> | undefined;
  const msgUsage = msgObj?.usage as Record<string, unknown> | undefined;

  for (const u of [msgUsage, topUsage]) {
    if (!u || typeof u !== "object") continue;
    if (typeof u.input_tokens === "number") acc.input_tokens = u.input_tokens;
    if (typeof u.output_tokens === "number") acc.output_tokens = u.output_tokens;
    if (typeof u.cache_read_input_tokens === "number") {
      acc.cache_read_input_tokens = u.cache_read_input_tokens;
    }
    if (typeof u.cache_creation_input_tokens === "number") {
      acc.cache_creation_input_tokens = u.cache_creation_input_tokens;
    }

    // OpenAI streaming/response format
    if (typeof u.prompt_tokens === "number") acc.input_tokens = u.prompt_tokens;
    if (typeof u.completion_tokens === "number") acc.output_tokens = u.completion_tokens;
    const details = u.prompt_tokens_details as Record<string, unknown> | undefined;
    if (details && typeof details.cached_tokens === "number") {
      acc.cache_read_input_tokens = details.cached_tokens;
    }
  }
}

/**
 * Deterministically aligns LLM request payloads for maximum KV prompt-cache hit rates.
 */
export function alignPromptPayload(
  inputBody: Record<string, unknown>,
  options: {
    prefixAlignment?: boolean;
    redactSecrets?: boolean;
    seenImageHashes?: Map<string, number>;
    keepRecentMessages?: number;
  } = {},
): AlignedPayloadResult {
  const prefixAlignment = options.prefixAlignment ?? true;
  const enableRedact = options.redactSecrets ?? true;
  const seenImageHashes = options.seenImageHashes ?? new Map<string, number>();
  const rawSerialized = JSON.stringify(inputBody);
  const rawTokens = estimateTokens(rawSerialized);

  const cloned = structuredClone(inputBody);
  const counters = {
    redactions: 0,
    types: new Set<string>(),
    folded: 0,
    firewallTriggers: 0,
    zeroWidthStripped: 0,
  };
  const visionCounters: VisionGuardCounters = {
    images_scanned: 0,
    images_deduped: 0,
    exif_bytes_stripped: 0,
    oversized_images: 0,
  };
  let breakpointsInjected = 0;
  let toolsSorted = 0;

  if (Array.isArray(cloned.tools) && cloned.tools.length > 0) {
    toolsSorted = cloned.tools.length;
    if (prefixAlignment) {
      cloned.tools.sort((a, b) => getToolSortKey(a).localeCompare(getToolSortKey(b)));
      const lastIdx = cloned.tools.length - 1;
      const lastTool = cloned.tools[lastIdx];
      if (lastTool && typeof lastTool === "object") {
        const rec = lastTool as Record<string, unknown>;
        if (!rec.cache_control && "input_schema" in rec) {
          rec.cache_control = { type: "ephemeral" };
          breakpointsInjected += 1;
        }
      }
    }
  }

  if (typeof cloned.system === "string") {
    const cleanSystem = processTextWithSecurity(cloned.system, enableRedact, false, counters);
    if (prefixAlignment && cleanSystem.length >= 256) {
      cloned.system = [
        {
          type: "text",
          text: cleanSystem,
          cache_control: { type: "ephemeral" },
        },
      ];
      breakpointsInjected += 1;
    } else {
      cloned.system = cleanSystem;
    }
  } else if (Array.isArray(cloned.system) && cloned.system.length > 0) {
    cloned.system = cloned.system.map((block, idx) => {
      if (block && typeof block === "object") {
        const rec = block as Record<string, unknown>;
        if (typeof rec.text === "string") {
          rec.text = processTextWithSecurity(rec.text, enableRedact, false, counters);
        }
        if (
          prefixAlignment &&
          idx === (cloned.system as unknown[]).length - 1 &&
          !rec.cache_control
        ) {
          rec.cache_control = { type: "ephemeral" };
          breakpointsInjected += 1;
        }
        return rec;
      }
      return block;
    });
  }

  let historyTombstoned = 0;
  let historyReclaimed = 0;
  if (Array.isArray(cloned.messages)) {
    const win = applySlidingHistoryWindow(cloned.messages, {
      keepRecent: options.keepRecentMessages ?? 6,
      injectBreakpoint: prefixAlignment,
    });
    historyTombstoned = win.tombstoned_blocks;
    historyReclaimed = win.history_tokens_reclaimed;
    breakpointsInjected += win.sliding_breakpoints_injected;

    cloned.messages = cloned.messages.map((msg, msgIdx) => {
      if (!msg || typeof msg !== "object") return msg;
      const msgRec = msg as Record<string, unknown>;
      const isToolRole = msgRec.role === "tool";

      if (typeof msgRec.content === "string") {
        msgRec.content = processTextWithSecurity(
          msgRec.content,
          enableRedact,
          isToolRole,
          counters,
        );
      } else if (Array.isArray(msgRec.content)) {
        msgRec.content = msgRec.content.map((part) => {
          if (!part || typeof part !== "object") return part;
          const guarded = guardVisionContentPart(
            part as Record<string, unknown>,
            msgIdx,
            seenImageHashes,
            visionCounters,
          );
          const isToolResult = guarded.type === "tool_result";
          if (typeof guarded.content === "string") {
            guarded.content = processTextWithSecurity(
              guarded.content,
              enableRedact,
              isToolResult,
              counters,
            );
          }
          if (typeof guarded.text === "string" && guarded.type !== "image" && !isToolResult) {
            guarded.text = processTextWithSecurity(guarded.text, enableRedact, false, counters);
          } else if (typeof guarded.text === "string" && isToolResult) {
            guarded.text = processTextWithSecurity(guarded.text, enableRedact, true, counters);
          }
          return guarded;
        });
      }
      return msgRec;
    });
  }

  const keptSerialized = JSON.stringify(cloned);
  const keptTokens = estimateTokens(keptSerialized);
  const savedTokens = Math.max(0, rawTokens - keptTokens);

  return {
    body: cloned,
    stats: {
      raw_tokens: rawTokens,
      kept_tokens: keptTokens,
      saved_tokens: savedTokens,
      redactions_count: counters.redactions,
      redacted_types: Array.from(counters.types).sort(),
      breakpoints_injected: breakpointsInjected,
      tools_sorted: toolsSorted,
      folded_blocks: counters.folded,
      images_scanned: visionCounters.images_scanned,
      images_deduped: visionCounters.images_deduped,
      exif_bytes_stripped: visionCounters.exif_bytes_stripped,
      oversized_images: visionCounters.oversized_images,
      tombstoned_blocks: historyTombstoned,
      history_tokens_reclaimed: historyReclaimed,
      firewall_triggers: counters.firewallTriggers,
      zero_width_stripped: counters.zeroWidthStripped,
      system_hash: sha256Short(cloned.system),
      tools_hash: sha256Short(cloned.tools),
    },
  };
}

export function attributeCacheMiss(
  prev: PrefixFingerprint | undefined,
  current: PrefixAlignStats,
  usage: ProviderUsageMetrics,
): string | undefined {
  if (usage.cache_read_input_tokens > 0) return undefined;
  if (!prev || prev.seen_turns === 0) {
    return usage.cache_creation_input_tokens > 0 ? "first_turn_warmup" : undefined;
  }
  if (prev.system_hash !== current.system_hash) return "system_prompt_mutated";
  if (prev.tools_hash !== current.tools_hash) return "tools_schema_mutated";
  if (usage.input_tokens > 0 || usage.cache_creation_input_tokens > 0) {
    return "upstream_cache_miss";
  }
  return undefined;
}
