import fs from "node:fs";
import path from "node:path";
import type { SavingsEvent, StatsSummary, UserSavingsBreakdown } from "../types.js";

const DEFAULT_DIR = ".ctxguard";
const METRICS_FILE = "metrics.jsonl";

export function estimateUsdSaved(
  savedTokens: number,
  pricePerMillionUsd = 3.0,
  turnsMultiplier = 5,
): number {
  if (savedTokens <= 0 || pricePerMillionUsd <= 0) return 0;
  // Saved tokens avoid both initial input cost and repeated cache-read billing across turns.
  const effectiveTokens = savedTokens * Math.max(1, turnsMultiplier * 0.2);
  const usd = (effectiveTokens / 1_000_000) * pricePerMillionUsd;
  return Math.round(usd * 1_000_000) / 1_000_000;
}

export class SavingsMetricsStore {
  private readonly filePath: string;

  constructor(workspaceDir = process.cwd()) {
    this.filePath = path.join(workspaceDir, DEFAULT_DIR, METRICS_FILE);
  }

  record(event: SavingsEvent): void {
    try {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      fs.appendFileSync(this.filePath, `${JSON.stringify(event)}\n`, "utf-8");
    } catch {
      // Telemetry failures must never break CLI or MCP tool execution.
    }
  }

  summarize(limit = 10, filter?: { tenantId?: string; sessionId?: string }): StatsSummary {
    if (!fs.existsSync(this.filePath)) {
      return {
        total_events: 0,
        total_raw_tokens: 0,
        total_kept_tokens: 0,
        total_saved_tokens: 0,
        overall_reduction_pct: 0,
        cache_hits: 0,
        total_redactions: 0,
        estimated_usd_saved: 0,
        provider_cache_read_tokens: 0,
        provider_cache_creation_tokens: 0,
        provider_input_tokens: 0,
        provider_output_tokens: 0,
        cache_hit_ratio_pct: 0,
        by_user: [],
        recent: [],
      };
    }

    const lines = fs
      .readFileSync(this.filePath, "utf-8")
      .split(/\r?\n/)
      .filter((l) => l.trim().length > 0);

    const events: SavingsEvent[] = [];
    const userMap = new Map<string, UserSavingsBreakdown>();
    let raw = 0;
    let kept = 0;
    let saved = 0;
    let hits = 0;
    let redactions = 0;
    let usdTotal = 0;
    let pCacheRead = 0;
    let pCacheCreate = 0;
    let pInput = 0;
    let pOutput = 0;

    for (const line of lines) {
      try {
        const parsed = JSON.parse(line) as SavingsEvent;
        if (filter?.tenantId && (parsed.tenant_id ?? parsed.user_id) !== filter.tenantId) {
          continue;
        }
        if (filter?.sessionId && parsed.session_id !== filter.sessionId) {
          continue;
        }
        events.push(parsed);
        const evRaw = parsed.raw_tokens || 0;
        const evKept = parsed.kept_tokens || 0;
        const evSaved = parsed.saved_tokens || 0;
        const evUsd = parsed.estimated_usd_saved ?? estimateUsdSaved(evSaved);
        const evCacheRead = parsed.provider_cache_read_tokens || 0;
        const evCacheCreate = parsed.provider_cache_creation_tokens || 0;
        const evInput = parsed.provider_input_tokens || 0;
        const evOutput = parsed.provider_output_tokens || 0;

        raw += evRaw;
        kept += evKept;
        saved += evSaved;
        usdTotal += evUsd;
        pCacheRead += evCacheRead;
        pCacheCreate += evCacheCreate;
        pInput += evInput;
        pOutput += evOutput;
        if (parsed.cache_hit) hits += 1;
        redactions += parsed.redactions_count || 0;

        const uid = parsed.user_id ?? "local";
        const u = userMap.get(uid) ?? {
          user_id: uid,
          events: 0,
          raw_tokens: 0,
          kept_tokens: 0,
          saved_tokens: 0,
          estimated_usd_saved: 0,
          provider_cache_read_tokens: 0,
          provider_cache_creation_tokens: 0,
        };
        u.events += 1;
        u.raw_tokens += evRaw;
        u.kept_tokens += evKept;
        u.saved_tokens += evSaved;
        u.provider_cache_read_tokens += evCacheRead;
        u.provider_cache_creation_tokens += evCacheCreate;
        u.estimated_usd_saved = Math.round((u.estimated_usd_saved + evUsd) * 1_000_000) / 1_000_000;
        userMap.set(uid, u);
      } catch {
        // Skip malformed lines cleanly.
      }
    }

    const overall = raw === 0 ? 0 : Math.round((saved / raw) * 1000) / 10;
    const totalProviderPrompt = pCacheRead + pCacheCreate + pInput;
    const cacheHitRatioPct =
      totalProviderPrompt === 0 ? 0 : Math.round((pCacheRead / totalProviderPrompt) * 1000) / 10;

    return {
      total_events: events.length,
      total_raw_tokens: raw,
      total_kept_tokens: kept,
      total_saved_tokens: saved,
      overall_reduction_pct: overall,
      cache_hits: hits,
      total_redactions: redactions,
      estimated_usd_saved: Math.round(usdTotal * 1_000_000) / 1_000_000,
      provider_cache_read_tokens: pCacheRead,
      provider_cache_creation_tokens: pCacheCreate,
      provider_input_tokens: pInput,
      provider_output_tokens: pOutput,
      cache_hit_ratio_pct: cacheHitRatioPct,
      by_user: Array.from(userMap.values()),
      recent: events.slice(-limit),
    };
  }
}
