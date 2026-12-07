import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { CtxGuardEngine } from "../core/engine.js";
import { estimateTokens } from "../core/ts-fallback.js";
import { alignPromptPayload } from "../proxy/llm-proxy.js";

export interface BenchTurnInput {
  type: "read" | "log" | "json" | "prompt";
  path?: string;
  command?: string;
  content?: string;
  output?: string;
  payload?: Record<string, unknown>;
}

export interface BenchTurnMetrics {
  turn: number;
  type: string;
  raw_tokens: number;
  kept_tokens: number;
  reduction_pct: number;
  signals_preserved: boolean;
}

export interface BenchmarkReport {
  session_turns: number;
  raw_context_tokens: number;
  kept_context_tokens: number;
  token_reduction_pct: number;
  baseline_cache_read_tokens: number;
  optimized_cache_read_tokens: number;
  cache_read_reduction_pct: number;
  baseline_estimated_usd: number;
  optimized_estimated_usd: number;
  estimated_usd_saved: number;
  signal_parity_pct: number;
  turns: BenchTurnMetrics[];
}

const ANSI_ESC = "\u001b";
const ANSI_REGEX = new RegExp(`${ANSI_ESC}\\[[0-9;?]*[ -/]*[@-~]`, "g");

function extractCriticalSignals(text: string): string[] {
  return text
    .split(/\r?\n/)
    .filter((l) => /error:|failed|assert|exception|ts\d{4}/i.test(l))
    .map((l) => l.trim().replace(ANSI_REGEX, ""))
    .filter(Boolean)
    .slice(0, 8);
}

/**
 * Generates a realistic 8-turn coding session fixture for `ctxguard bench --sample`.
 */
export function buildSampleSessionTurns(): BenchTurnInput[] {
  const bigModule = [
    'import fs from "node:fs";',
    "export interface AuthConfig { issuer: string; timeoutMs: number; }",
    ...Array.from({ length: 18 }, (_, i) =>
      [
        `export function handler_${i}(cfg: AuthConfig, id: string): string {`,
        "  const prefix = `auth-${cfg.issuer}-${id}`;",
        `  const limit = Math.max(100, cfg.timeoutMs + ${i});`,
        "  return `${prefix}:${limit}`;",
        "}",
      ].join("\n"),
    ),
  ].join("\n");

  const noisyTestLog = [
    ...Array.from({ length: 85 }, (_, i) => `\u001b[32m✔ unit test #${i} passed (1.2ms)\u001b[0m`),
    ...Array.from({ length: 25 }, () => "2026-12-07T12:00:00Z INFO polling worker queue"),
    "\u001b[31mERROR: TokenValidator failed at src/auth.ts:88\u001b[0m",
  ].join("\n");

  const largeJson = JSON.stringify({
    status: "ok",
    total: 50,
    rows: Array.from({ length: 50 }, (_, i) => ({
      id: i,
      email: `dev-${i}@example.com`,
      nested: { trace: { span: { detail: `item-${i}` } } },
    })),
  });

  return [
    { type: "read", path: "src/auth.ts", content: bigModule },
    { type: "log", command: "npm test", output: noisyTestLog },
    { type: "read", path: "src/auth.ts", content: bigModule },
    { type: "json", content: largeJson },
    {
      type: "prompt",
      payload: {
        system: "You are a senior reliability engineer. ".repeat(14),
        tools: [
          { name: "z_lint", input_schema: { type: "object" } },
          { name: "a_read", input_schema: { type: "object" } },
        ],
        messages: [{ role: "user", content: "Inspect failure in src/auth.ts" }],
      },
    },
    {
      type: "read",
      path: "src/auth.ts",
      content: bigModule.replace("Math.max(100,", "Math.max(250,"),
    },
    { type: "log", command: "npm test", output: noisyTestLog },
    {
      type: "read",
      path: "src/auth.ts",
      content: bigModule.replace("Math.max(100,", "Math.max(250,"),
    },
  ];
}

export function parseJsonlSession(rawJsonl: string): BenchTurnInput[] {
  const turns: BenchTurnInput[] = [];
  for (const line of rawJsonl.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const row = JSON.parse(trimmed) as Record<string, unknown>;
    if (row.type === "read" || row.type === "log" || row.type === "json" || row.type === "prompt") {
      turns.push(row as unknown as BenchTurnInput);
    } else if (typeof row.command === "string" || typeof row.output === "string") {
      turns.push({
        type: "log",
        command: String(row.command ?? "shell"),
        output: String(row.output ?? ""),
      });
    } else if (typeof row.path === "string" && typeof row.content === "string") {
      turns.push({ type: "read", path: row.path, content: row.content });
    } else if (row.payload && typeof row.payload === "object") {
      turns.push({ type: "prompt", payload: row.payload as Record<string, unknown> });
    } else if (Array.isArray(row.messages)) {
      turns.push({ type: "prompt", payload: row });
    }
  }
  return turns;
}

/**
 * Replays a session transcript with vs. without ctxguard to quantify token savings,
 * cumulative multi-turn cache_read reduction, USD savings, and signal parity.
 */
export async function runReplayBenchmark(
  turnsInput: BenchTurnInput[],
  options: { pricePerMillionInputUsd?: number; pricePerMillionCacheReadUsd?: number } = {},
): Promise<BenchmarkReport> {
  const inputPrice = options.pricePerMillionInputUsd ?? 3.0;
  const cacheReadPrice = options.pricePerMillionCacheReadUsd ?? 0.3;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ctxguard-bench-"));
  const engine = new CtxGuardEngine(tmpDir);

  let rawTotal = 0;
  let keptTotal = 0;
  let baselineCumulative = 0;
  let optimizedCumulative = 0;
  let baselineCacheRead = 0;
  let optimizedCacheRead = 0;
  let signalsChecked = 0;
  let signalsMatched = 0;
  const turnRows: BenchTurnMetrics[] = [];

  try {
    for (let idx = 0; idx < turnsInput.length; idx += 1) {
      const turnNo = idx + 1;
      const item = turnsInput[idx];

      // Prior turns accumulate as cache_read on every subsequent turn.
      baselineCacheRead += baselineCumulative;
      optimizedCacheRead += optimizedCumulative;

      let rawTokens = 0;
      let keptTokens = 0;
      let preserved = true;

      if (item.type === "read") {
        const filePath = item.path ?? "file.ts";
        const content = item.content ?? "";
        const res = await engine.readFile(filePath, content, {
          sessionId: "bench-session",
          turn: turnNo,
          adaptiveBudget: true,
        });
        rawTokens = res.raw_tokens;
        keptTokens = res.kept_tokens;
      } else if (item.type === "log") {
        const rawOut = item.output ?? item.content ?? "";
        const expectedSignals = extractCriticalSignals(rawOut);
        const res = await engine.compactLog(
          rawOut,
          undefined,
          `bench:${item.command ?? "log"}`,
          "bench",
          "bench-session",
          turnNo,
          true,
        );
        rawTokens = res.raw_tokens;
        keptTokens = res.kept_tokens;
        if (expectedSignals.length > 0) {
          signalsChecked += expectedSignals.length;
          for (const sig of expectedSignals) {
            if (res.output.includes(sig)) signalsMatched += 1;
            else preserved = false;
          }
        }
      } else if (item.type === "json") {
        const rawJson = item.content ?? "{}";
        const res = await engine.foldJson(
          rawJson,
          undefined,
          "bench:json",
          "bench",
          "bench-session",
          turnNo,
          true,
        );
        rawTokens = res.raw_tokens;
        keptTokens = res.kept_tokens;
      } else if (item.type === "prompt") {
        const payload = item.payload ?? {};
        const aligned = alignPromptPayload(payload);
        rawTokens = aligned.stats.raw_tokens;
        keptTokens = aligned.stats.kept_tokens;
      } else {
        rawTokens = estimateTokens(JSON.stringify(item));
        keptTokens = rawTokens;
      }

      rawTotal += rawTokens;
      keptTotal += keptTokens;
      baselineCumulative += rawTokens;
      optimizedCumulative += keptTokens;

      const pct =
        rawTokens === 0 ? 0 : Math.round(((rawTokens - keptTokens) / rawTokens) * 1000) / 10;
      turnRows.push({
        turn: turnNo,
        type: item.type,
        raw_tokens: rawTokens,
        kept_tokens: keptTokens,
        reduction_pct: pct,
        signals_preserved: preserved,
      });
    }
  } finally {
    engine.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const tokenReductionPct =
    rawTotal === 0 ? 0 : Math.round(((rawTotal - keptTotal) / rawTotal) * 1000) / 10;
  const cacheReadReductionPct =
    baselineCacheRead === 0
      ? 0
      : Math.round(((baselineCacheRead - optimizedCacheRead) / baselineCacheRead) * 1000) / 10;
  const baselineUsd =
    (rawTotal / 1_000_000) * inputPrice + (baselineCacheRead / 1_000_000) * cacheReadPrice;
  const optimizedUsd =
    (keptTotal / 1_000_000) * inputPrice + (optimizedCacheRead / 1_000_000) * cacheReadPrice;
  const parityPct =
    signalsChecked === 0 ? 100 : Math.round((signalsMatched / signalsChecked) * 1000) / 10;

  return {
    session_turns: turnsInput.length,
    raw_context_tokens: rawTotal,
    kept_context_tokens: keptTotal,
    token_reduction_pct: tokenReductionPct,
    baseline_cache_read_tokens: baselineCacheRead,
    optimized_cache_read_tokens: optimizedCacheRead,
    cache_read_reduction_pct: cacheReadReductionPct,
    baseline_estimated_usd: Math.round(baselineUsd * 1_000_000) / 1_000_000,
    optimized_estimated_usd: Math.round(optimizedUsd * 1_000_000) / 1_000_000,
    estimated_usd_saved:
      Math.round(Math.max(0, baselineUsd - optimizedUsd) * 1_000_000) / 1_000_000,
    signal_parity_pct: parityPct,
    turns: turnRows,
  };
}

export function formatBenchmarkReport(report: BenchmarkReport): string {
  const lines: string[] = [
    `ctxguard Deterministic Session Replay Benchmark (${report.session_turns} turns)`,
    `  Raw Context Tokens:         ${report.raw_context_tokens.toLocaleString()} -> ${report.kept_context_tokens.toLocaleString()} (${report.token_reduction_pct}% saved)`,
    `  Cumulative Cache-Read Sim:  ${report.baseline_cache_read_tokens.toLocaleString()} -> ${report.optimized_cache_read_tokens.toLocaleString()} (${report.cache_read_reduction_pct}% cache-read saved)`,
    `  Estimated Session Cost:     $${report.baseline_estimated_usd.toFixed(6)} -> $${report.optimized_estimated_usd.toFixed(6)} ($${report.estimated_usd_saved.toFixed(6)} saved)`,
    `  Error Signal Parity:        ${report.signal_parity_pct}%`,
  ];
  return lines.join("\n");
}
