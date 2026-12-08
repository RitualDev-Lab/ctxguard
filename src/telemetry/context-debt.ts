import fs from "node:fs";
import path from "node:path";
import type { AuditEntry } from "../security/audit.js";
import { loadWorkspacePolicy } from "../security/policy.js";
import type { SavingsEvent } from "../types.js";

export type DebtCategory =
  | "retry_loop_churn"
  | "oversized_untyped_module"
  | "missing_module_docs"
  | "noisy_build_target"
  | "secret_leak_hotspot"
  | "large_unindexed_payload";

export interface ContextDebtHotspot {
  target: string;
  category: DebtCategory;
  events: number;
  failures_or_denies: number;
  total_raw_tokens: number;
  total_kept_tokens: number;
  estimated_usd_burn: number;
  severity: "high" | "medium" | "low";
  remediation: string;
}

export interface ContextDebtReport {
  workspace_dir: string;
  analyzed_audit_entries: number;
  analyzed_metric_events: number;
  total_raw_tokens_burned: number;
  total_estimated_usd_burn: number;
  hotspots: ContextDebtHotspot[];
}

export function readJsonlRecords<T>(filePath: string): T[] {
  if (!fs.existsSync(filePath)) return [];
  const out: T[] = [];
  for (const line of fs.readFileSync(filePath, "utf-8").split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      out.push(JSON.parse(line) as T);
    } catch {
      // Skip corrupted JSONL row cleanly.
    }
  }
  return out;
}

function normalizeTargetKey(raw: string): string {
  return (
    raw
      .replace(/^(mcp:read:|mcp:span:|mcp:exec:|hook:post:read:|wrap:|cli:|bench:|cow:)/, "")
      .replace(/\\/g, "/")
      .trim() || raw
  );
}

function inspectRepoFileSignals(
  workspaceDir: string,
  target: string,
): { isLocalFile: boolean; missingDocs: boolean; untypedJs: boolean } {
  const clean = target.split(/\s+/)[0];
  const candidate = path.resolve(workspaceDir, clean);
  if (!clean.includes("/") && !clean.includes(".")) {
    return { isLocalFile: false, missingDocs: false, untypedJs: false };
  }
  if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile()) {
    return { isLocalFile: false, missingDocs: false, untypedJs: false };
  }

  const ext = path.extname(candidate).toLowerCase();
  const dir = path.dirname(candidate);
  const hasDirReadme =
    fs.existsSync(path.join(dir, "README.md")) ||
    fs.existsSync(path.join(path.dirname(dir), "README.md"));
  const untypedJs = ext === ".js" || ext === ".jsx" || ext === ".mjs" || ext === ".cjs";
  return {
    isLocalFile: true,
    missingDocs: !hasDirReadme,
    untypedJs,
  };
}

function classifyHotspot(
  workspaceDir: string,
  target: string,
  stats: {
    events: number;
    failures: number;
    redactions: number;
    totalRaw: number;
    totalKept: number;
  },
): { category: DebtCategory; remediation: string } {
  if (stats.failures >= 3) {
    return {
      category: "retry_loop_churn",
      remediation: `Agents hit ${stats.failures} failures/denies on '${target}'. Add deterministic fixtures, typed interfaces, or stricter pre-check scripts before invoking agents.`,
    };
  }
  if (stats.redactions >= 2) {
    return {
      category: "secret_leak_hotspot",
      remediation: `Move credentials referenced near '${target}' out of tracked paths and block via ctxguard.toml denied_paths.`,
    };
  }

  const sig = inspectRepoFileSignals(workspaceDir, target);
  if (sig.isLocalFile && sig.untypedJs) {
    return {
      category: "oversized_untyped_module",
      remediation: `Add TypeScript declarations (.d.ts or migrate '${target}' to .ts) + exported signatures so Tree-sitter skeletons replace blind raw reads.`,
    };
  }
  if (sig.isLocalFile && sig.missingDocs) {
    return {
      category: "missing_module_docs",
      remediation: `Add a concise README.md / entrypoint map in '${path.posix.dirname(target) || "."}' so fresh agent sessions orient in 1 turn.`,
    };
  }

  if (/\b(npm|pnpm|yarn|cargo|pytest|go\s+test|vitest|jest|tsc|build|lint)\b/i.test(target)) {
    return {
      category: "noisy_build_target",
      remediation: `Route '${target}' exclusively through 'ctxguard wrap' / 'ctx_exec' and enable quiet CI flags.`,
    };
  }

  return {
    category: "large_unindexed_payload",
    remediation: `Refresh semantic index ('ctxguard index') or configure [[custom_rules]] truncation for '${target}'.`,
  };
}

/**
 * Mines `.ctxguard/audit.jsonl` and `.ctxguard/metrics.jsonl` to surface modules & commands
 * causing recurring token waste or retry churn ("Context Debt") with ranked fixes.
 */
export function analyzeContextDebt(
  workspaceDir = process.cwd(),
  options: { topN?: number; pricePerMillionInputUsd?: number } = {},
): ContextDebtReport {
  const auditEntries = readJsonlRecords<AuditEntry>(
    path.join(workspaceDir, ".ctxguard", "audit.jsonl"),
  );
  const metricEvents = readJsonlRecords<SavingsEvent>(
    path.join(workspaceDir, ".ctxguard", "metrics.jsonl"),
  );
  const policy = loadWorkspacePolicy(workspaceDir);
  const inputPrice = options.pricePerMillionInputUsd ?? policy.price_per_million_input_usd ?? 3.0;

  const buckets = new Map<
    string,
    { events: number; failures: number; redactions: number; totalRaw: number; totalKept: number }
  >();

  const upsert = (target: string, raw: number, kept: number, failed: boolean, redacts: number) => {
    const key = normalizeTargetKey(target);
    const cur = buckets.get(key) ?? {
      events: 0,
      failures: 0,
      redactions: 0,
      totalRaw: 0,
      totalKept: 0,
    };
    cur.events += 1;
    if (failed) cur.failures += 1;
    cur.redactions += redacts;
    cur.totalRaw += raw;
    cur.totalKept += kept;
    buckets.set(key, cur);
  };

  for (const a of auditEntries) {
    upsert(
      a.target,
      a.raw_tokens || 0,
      a.kept_tokens || 0,
      a.decision === "deny" || a.action.includes("circuit_breaker"),
      a.redactions_count || 0,
    );
  }

  for (const m of metricEvents) {
    upsert(m.command, m.raw_tokens || 0, m.kept_tokens || 0, false, m.redactions_count || 0);
  }

  const hotspots: ContextDebtHotspot[] = [];
  let totalRawBurned = 0;

  for (const [target, stats] of buckets.entries()) {
    totalRawBurned += stats.totalRaw;
    if (stats.totalRaw < 500 && stats.failures < 2) continue;
    const usdBurn = Math.round((stats.totalRaw / 1_000_000) * inputPrice * 1_000_000) / 1_000_000;
    const { category, remediation } = classifyHotspot(workspaceDir, target, stats);
    const severity: "high" | "medium" | "low" =
      stats.failures >= 3 || stats.totalRaw >= 15_000
        ? "high"
        : stats.totalRaw >= 4_000 || stats.events >= 4
          ? "medium"
          : "low";
    hotspots.push({
      target,
      category,
      events: stats.events,
      failures_or_denies: stats.failures,
      total_raw_tokens: stats.totalRaw,
      total_kept_tokens: stats.totalKept,
      estimated_usd_burn: usdBurn,
      severity,
      remediation,
    });
  }

  hotspots.sort(
    (a, b) =>
      b.failures_or_denies * 5000 +
      b.total_raw_tokens -
      (a.failures_or_denies * 5000 + a.total_raw_tokens),
  );

  const limited = hotspots.slice(0, Math.max(1, options.topN ?? 10));
  const totalUsdBurn =
    Math.round(limited.reduce((acc, h) => acc + h.estimated_usd_burn, 0) * 1_000_000) / 1_000_000;

  return {
    workspace_dir: workspaceDir,
    analyzed_audit_entries: auditEntries.length,
    analyzed_metric_events: metricEvents.length,
    total_raw_tokens_burned: totalRawBurned,
    total_estimated_usd_burn: totalUsdBurn,
    hotspots: limited,
  };
}

export function formatContextDebtReport(report: ContextDebtReport): string {
  const lines = [
    `ctxguard Context Debt Report (audit=${report.analyzed_audit_entries}, metrics=${report.analyzed_metric_events}, burned=${report.total_raw_tokens_burned.toLocaleString()} raw tokens, ~$${report.total_estimated_usd_burn.toFixed(4)})`,
  ];
  if (report.hotspots.length === 0) {
    lines.push("  No significant context debt hotspots detected yet.");
    return lines.join("\n");
  }
  for (const h of report.hotspots) {
    lines.push(
      `  [${h.severity.toUpperCase()}] ${h.target} (${h.category}) — ${h.total_raw_tokens.toLocaleString()} raw tokens, fails=${h.failures_or_denies}, ~$${h.estimated_usd_burn.toFixed(4)}`,
    );
    lines.push(`    Fix: ${h.remediation}`);
  }
  return lines.join("\n");
}
