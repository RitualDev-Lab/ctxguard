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

export interface GoldenTrajectoryPlaybook {
  title: string;
  source_turns: number;
  token_reduction_pct: number;
  signal_parity_pct: number;
  recommended_sequence: string[];
  few_shot_rules: string[];
  markdown: string;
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

/**
 * Distill high-parity, high-savings `ctxguard bench` replays into concise workflow playbooks
 * and few-shot rules suitable for committing into `SKILL.md`.
 */
export function distillGoldenTrajectory(
  report: BenchmarkReport,
  turnsInput: BenchTurnInput[],
  title = "Verified Low-Token Debugging Playbook",
): GoldenTrajectoryPlaybook {
  const effectiveSteps: string[] = [];
  const rules = new Set<string>();

  for (let i = 0; i < report.turns.length; i += 1) {
    const m = report.turns[i];
    const src = turnsInput[i];
    if (!m.signals_preserved || m.reduction_pct < 35) continue;

    if (m.type === "read") {
      const target = src?.path ?? "source file";
      effectiveSteps.push(`ctx_read_file("${target}") [saved ${m.reduction_pct}%]`);
      rules.add(
        "Read Tree-sitter AST skeletons first and rely on SHA-256 unchanged stubs before fetching targeted line spans.",
      );
    } else if (m.type === "log") {
      const cmd = src?.command ?? "test suite";
      effectiveSteps.push(`ctx_exec("${cmd}") [saved ${m.reduction_pct}%]`);
      rules.add(
        `Wrap noisy '${cmd}' runs with ctx_exec / ctxguard wrap so stack traces stay 100% intact while passing chatter is stripped.`,
      );
    } else if (m.type === "json") {
      effectiveSteps.push(`ctx_fold_json(payload) [saved ${m.reduction_pct}%]`);
      rules.add(
        "Fold large JSON/API dumps into typed schemas + sample rows rather than dumping full response arrays.",
      );
    } else if (m.type === "prompt") {
      effectiveSteps.push(`ctxguard_proxy(prefix_align) [saved ${m.reduction_pct}%]`);
      rules.add(
        "Keep tool schemas sorted and static system prefixes pinned through ctxguard proxy.",
      );
    }
  }

  const dedupedSteps = Array.from(new Set(effectiveSteps)).slice(0, 6);
  const fewShotRules = Array.from(rules);
  const mdLines = [
    `### Golden Trajectory: ${title}`,
    "",
    `- **Proven Savings**: **${report.token_reduction_pct}%** token reduction across ${report.session_turns} turns (${report.signal_parity_pct}% error signal parity, **$${report.estimated_usd_saved.toFixed(6)}** saved/session).`,
    "",
    "#### Recommended Tool Sequence",
    ...dedupedSteps.map((s, idx) => `${idx + 1}. \`${s}\``),
    "",
    "#### Distilled Few-Shot Rules",
    ...fewShotRules.map((r) => `- ${r}`),
    "",
  ];

  return {
    title,
    source_turns: report.session_turns,
    token_reduction_pct: report.token_reduction_pct,
    signal_parity_pct: report.signal_parity_pct,
    recommended_sequence: dedupedSteps,
    few_shot_rules: fewShotRules,
    markdown: mdLines.join("\n"),
  };
}

export {
  exportShareArtifacts,
  createSignedBenchmarkCard,
  verifySignedBenchmarkCard,
} from "./share-badge.js";
