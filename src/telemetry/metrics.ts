import fs from "node:fs";
import path from "node:path";
import type { SavingsEvent, StatsSummary } from "../types.js";

const DEFAULT_DIR = ".ctxguard";
const METRICS_FILE = "metrics.jsonl";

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

  summarize(limit = 10): StatsSummary {
    if (!fs.existsSync(this.filePath)) {
      return {
        total_events: 0,
        total_raw_tokens: 0,
        total_kept_tokens: 0,
        total_saved_tokens: 0,
        overall_reduction_pct: 0,
        cache_hits: 0,
        recent: [],
      };
    }

    const lines = fs
      .readFileSync(this.filePath, "utf-8")
      .split(/\r?\n/)
      .filter((l) => l.trim().length > 0);

    const events: SavingsEvent[] = [];
    let raw = 0;
    let kept = 0;
    let saved = 0;
    let hits = 0;

    for (const line of lines) {
      try {
        const parsed = JSON.parse(line) as SavingsEvent;
        events.push(parsed);
        raw += parsed.raw_tokens || 0;
        kept += parsed.kept_tokens || 0;
        saved += parsed.saved_tokens || 0;
        if (parsed.cache_hit) hits += 1;
      } catch {
        // Skip malformed lines cleanly.
      }
    }

    const overall = raw === 0 ? 0 : Math.round((saved / raw) * 1000) / 10;
    return {
      total_events: events.length,
      total_raw_tokens: raw,
      total_kept_tokens: kept,
      total_saved_tokens: saved,
      overall_reduction_pct: overall,
      cache_hits: hits,
      recent: events.slice(-limit),
    };
  }
}
