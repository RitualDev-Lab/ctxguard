import crypto from "node:crypto";
import { estimateTokens } from "../core/ts-fallback.js";

export interface HistoryWindowResult {
  tombstoned_blocks: number;
  history_tokens_reclaimed: number;
  sliding_breakpoints_injected: number;
}

/**
 * Phase 6 Sliding Two-Breakpoint History Window:
 * - Preserves Breakpoint 1 (`system` + `tools`) and active tail (`keepRecent` newest messages).
 * - Tombstones stale `tool_result` / `tool` blocks strictly older than the active tail.
 * - Injects Breakpoint 2 (`cache_control: { type: "ephemeral" }`) on the boundary block.
 */
export function applySlidingHistoryWindow(
  messages: unknown[],
  options: { keepRecent?: number; minCharsToTombstone?: number; injectBreakpoint?: boolean } = {},
): HistoryWindowResult {
  const keepRecent = options.keepRecent ?? 6;
  const minChars = options.minCharsToTombstone ?? 360;
  const injectBreakpoint = options.injectBreakpoint ?? true;

  if (messages.length < keepRecent + 2) {
    return {
      tombstoned_blocks: 0,
      history_tokens_reclaimed: 0,
      sliding_breakpoints_injected: 0,
    };
  }

  const boundaryIdx = messages.length - keepRecent - 1;
  let tombstoned = 0;
  let reclaimed = 0;
  let breakpoints = 0;

  for (let i = 0; i <= boundaryIdx; i += 1) {
    const msg = messages[i];
    if (!msg || typeof msg !== "object") continue;
    const msgRec = msg as Record<string, unknown>;

    if (
      msgRec.role === "tool" &&
      typeof msgRec.content === "string" &&
      msgRec.content.length > minChars &&
      !msgRec.content.startsWith("[ctxguard history-window:")
    ) {
      const beforeTok = estimateTokens(msgRec.content);
      const digest = crypto.createHash("sha256").update(msgRec.content).digest("hex").slice(0, 12);
      const stub = `[ctxguard history-window: tombstoned stale tool output from msg #${i + 1} (${beforeTok} tokens reclaimed, sha256:${digest})]`;
      const afterTok = estimateTokens(stub);
      msgRec.content = stub;
      tombstoned += 1;
      reclaimed += Math.max(0, beforeTok - afterTok);
      continue;
    }

    if (Array.isArray(msgRec.content)) {
      const parts = msgRec.content;
      for (let p = 0; p < parts.length; p += 1) {
        const part = parts[p];
        if (!part || typeof part !== "object") continue;
        const partRec = part as Record<string, unknown>;

        if (partRec.type === "tool_result") {
          const rawText =
            typeof partRec.content === "string"
              ? partRec.content
              : typeof partRec.text === "string"
                ? partRec.text
                : "";
          if (rawText.length > minChars && !rawText.startsWith("[ctxguard history-window:")) {
            const beforeTok = estimateTokens(rawText);
            const digest = crypto.createHash("sha256").update(rawText).digest("hex").slice(0, 12);
            const stub = `[ctxguard history-window: tombstoned stale tool_result from msg #${i + 1} (${beforeTok} tokens reclaimed, sha256:${digest})]`;
            const afterTok = estimateTokens(stub);
            if (typeof partRec.content === "string") partRec.content = stub;
            else partRec.text = stub;
            tombstoned += 1;
            reclaimed += Math.max(0, beforeTok - afterTok);
          }
        }

        // Inject Breakpoint 2 on the last content block at the sliding boundary message.
        if (
          injectBreakpoint &&
          i === boundaryIdx &&
          p === parts.length - 1 &&
          !partRec.cache_control
        ) {
          partRec.cache_control = { type: "ephemeral" };
          breakpoints += 1;
        }
      }
    } else if (
      injectBreakpoint &&
      i === boundaryIdx &&
      typeof msgRec.content === "string" &&
      msgRec.role === "user"
    ) {
      msgRec.content = [
        {
          type: "text",
          text: msgRec.content,
          cache_control: { type: "ephemeral" },
        },
      ];
      breakpoints += 1;
    }
  }

  return {
    tombstoned_blocks: tombstoned,
    history_tokens_reclaimed: reclaimed,
    sliding_breakpoints_injected: breakpoints,
  };
}
