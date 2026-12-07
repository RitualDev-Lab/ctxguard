import fs from "node:fs";
import path from "node:path";
import type { SavingsEvent } from "../types.js";
import type { AuditEntry } from "./audit.js";

export interface SuggestedCompressionRule {
  pattern: string;
  events: number;
  avg_raw_tokens: number;
  recommended_mode: "log_compact" | "json_fold" | "diagnostics_group" | "xml_yaml_fold";
  recommended_max_tokens: number;
  reason: string;
}

export interface PolicyOptimizationReport {
  analyzed_audit_entries: number;
  analyzed_metric_events: number;
  suggested_default_max_tokens: number;
  suggestions: SuggestedCompressionRule[];
  toml_snippet: string;
}

function readJsonLines<T>(filePath: string): T[] {
  if (!fs.existsSync(filePath)) return [];
  const out: T[] = [];
  for (const line of fs.readFileSync(filePath, "utf-8").split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      out.push(JSON.parse(line) as T);
    } catch {
      // Skip malformed line.
    }
  }
  return out;
}

function normalizePattern(cmdOrTarget: string): string {
  const parts = cmdOrTarget
    .replace(/^(cli:|mcp:|wrap:|hook:post:|hook:pre:)/, "")
    .trim()
    .split(/\s+/);
  return parts.slice(0, 2).join(" ") || cmdOrTarget;
}

function inferModeForHotspot(
  pattern: string,
  sampleMode: string,
): "log_compact" | "json_fold" | "diagnostics_group" | "xml_yaml_fold" {
  const lower = pattern.toLowerCase();
  if (/kubectl|helm|k8s|yaml|xml|curl|openapi|maven|pom/.test(lower)) {
    return "xml_yaml_fold";
  }
  if (/tsc|cargo|mypy|eslint|pytest|vitest|jest/.test(lower)) {
    return "diagnostics_group";
  }
  if (sampleMode === "json_fold" || sampleMode === "schema_fold" || lower.includes("json")) {
    return "json_fold";
  }
  return "log_compact";
}

/**
 * Phase 7 Self-Tuning Compression Optimizer:
 * Scans `.ctxguard/audit.jsonl` + `.ctxguard/metrics.jsonl` for recurring high-token targets
 * and generates concrete folding/budget rules for `ctxguard.toml`.
 */
export function optimizePolicyFromLogs(workspaceDir = process.cwd()): PolicyOptimizationReport {
  const auditPath = path.join(workspaceDir, ".ctxguard", "audit.jsonl");
  const metricsPath = path.join(workspaceDir, ".ctxguard", "metrics.jsonl");
  const auditEntries = readJsonLines<AuditEntry>(auditPath);
  const metricEvents = readJsonLines<SavingsEvent>(metricsPath);

  const buckets = new Map<
    string,
    { count: number; totalRaw: number; totalKept: number; sampleMode: string }
  >();

  for (const ev of metricEvents) {
    const key = normalizePattern(ev.command);
    const cur = buckets.get(key) ?? { count: 0, totalRaw: 0, totalKept: 0, sampleMode: ev.mode };
    cur.count += 1;
    cur.totalRaw += ev.raw_tokens || 0;
    cur.totalKept += ev.kept_tokens || 0;
    buckets.set(key, cur);
  }

  for (const a of auditEntries) {
    if (a.raw_tokens <= 0) continue;
    const key = normalizePattern(a.target);
    const cur = buckets.get(key) ?? {
      count: 0,
      totalRaw: 0,
      totalKept: 0,
      sampleMode: "log_compact",
    };
    cur.count += 1;
    cur.totalRaw += a.raw_tokens;
    cur.totalKept += a.kept_tokens;
    buckets.set(key, cur);
  }

  const suggestions: SuggestedCompressionRule[] = [];
  for (const [pattern, stats] of buckets.entries()) {
    const avgRaw = Math.round(stats.totalRaw / Math.max(1, stats.count));
    if (avgRaw < 800 && stats.count < 3) continue;
    if (avgRaw < 400) continue;
    const mode = inferModeForHotspot(pattern, stats.sampleMode);
    const recommendedCap = avgRaw > 5000 ? 1200 : avgRaw > 2000 ? 1500 : 1800;
    suggestions.push({
      pattern,
      events: stats.count,
      avg_raw_tokens: avgRaw,
      recommended_mode: mode,
      recommended_max_tokens: recommendedCap,
      reason: `High-token hotspot averaging ${avgRaw} raw tokens across ${stats.count} calls`,
    });
  }

  suggestions.sort((a, b) => b.avg_raw_tokens * b.events - a.avg_raw_tokens * a.events);

  const suggestedMaxTokens =
    suggestions.length > 0
      ? Math.min(...suggestions.slice(0, 3).map((s) => s.recommended_max_tokens))
      : 2000;

  const snippetLines = [
    "# Auto-tuned by `ctxguard policy optimize`",
    `default_max_tokens = ${suggestedMaxTokens}`,
  ];
  for (const s of suggestions.slice(0, 6)) {
    snippetLines.push(
      "",
      "[[custom_rules]]",
      `pattern = "${s.pattern.replaceAll('"', '\\"')}"`,
      `mode = "${s.recommended_mode}"`,
      `max_tokens = ${s.recommended_max_tokens}`,
      `# ${s.reason}`,
    );
  }

  return {
    analyzed_audit_entries: auditEntries.length,
    analyzed_metric_events: metricEvents.length,
    suggested_default_max_tokens: suggestedMaxTokens,
    suggestions: suggestions.slice(0, 10),
    toml_snippet: `${snippetLines.join("\n")}\n`,
  };
}
