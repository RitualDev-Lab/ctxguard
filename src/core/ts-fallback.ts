import crypto from "node:crypto";
import path from "node:path";
import { groupCompilerDiagnostics, looksLikeDiagnostics } from "../payload/diagnostics.js";
import { looksLikeGitDiff, sliceSemanticGitDiff } from "../payload/git-diff.js";
import { foldStructuredProtocol } from "../payload/schema-fold.js";
import { inspectAndSanitizePromptInjection } from "../security/dlp.js";
import { type RedactionReport, redactSecrets } from "../security/redact.js";
import type { OptimizeResult, ReadFileOptions } from "../types.js";

// Match CSI / SGR ANSI escape sequences safely.
const ANSI_ESC = "\u001b";
const ANSI_REGEX = new RegExp(`${ANSI_ESC}\\[[0-9;?]*[ -/]*[@-~]`, "g");
const NORM_REGEX =
  /(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b\d+\.\d+ms\b|\b\d+ms\b)/gi;

export function estimateTokens(text: string): number {
  if (!text) return 0;
  // Approximate BPE token count deterministically (~3.8 chars/token).
  const chunks = text.match(/[A-Za-z0-9_]+|[^\sA-Za-z0-9_]+|\s+/g) ?? [];
  let total = 0;
  for (const ch of chunks) {
    if (/^\s+$/.test(ch)) {
      total += Math.max(1, Math.ceil(ch.length / 4));
    } else {
      total += Math.max(1, Math.ceil(ch.length / 3.8));
    }
  }
  return total;
}

export function enforceTokenBudget(
  text: string,
  maxTokens: number,
): { text: string; truncated: boolean } {
  const raw = estimateTokens(text);
  if (maxTokens <= 0 || raw <= maxTokens) {
    return { text, truncated: false };
  }
  const lines = text.split("\n");
  if (lines.length <= 2) {
    const maxChars = Math.max(32, maxTokens * 3);
    return {
      text: `${text.slice(0, maxChars)}\n... [ctxguard: truncated to fit ~${maxTokens} token budget]`,
      truncated: true,
    };
  }

  const headBudget = Math.max(10, Math.floor((maxTokens - 18) * 0.35));
  const tailBudget = Math.max(10, maxTokens - 18 - headBudget);

  const headLines: string[] = [];
  let headTokens = 0;
  for (const line of lines) {
    const lt = estimateTokens(line);
    if (headTokens + lt > headBudget && headLines.length > 0) break;
    headLines.push(line);
    headTokens += lt;
  }

  const tailLines: string[] = [];
  let tailTokens = 0;
  for (let i = lines.length - 1; i >= headLines.length; i -= 1) {
    const line = lines[i];
    const lt = estimateTokens(line);
    if (tailTokens + lt > tailBudget && tailLines.length > 0) break;
    tailLines.unshift(line);
    tailTokens += lt;
  }

  const omittedLines = Math.max(0, lines.length - headLines.length - tailLines.length);
  const combined = `${headLines.join("\n")}\n... [ctxguard: ${omittedLines} lines omitted to fit ~${maxTokens} token budget] ...\n${tailLines.join("\n")}`;
  return { text: combined, truncated: true };
}

function isHighSignalLine(line: string): boolean {
  const lower = line.toLowerCase();
  return (
    lower.includes("error") ||
    lower.includes("fail") ||
    lower.includes("panic") ||
    lower.includes("exception") ||
    lower.includes("traceback") ||
    lower.includes("warn") ||
    lower.includes("fatal") ||
    lower.includes("exit code") ||
    lower.includes("not ok") ||
    lower.includes("✖") ||
    lower.includes("×")
  );
}

function isDisposableNoise(line: string): boolean {
  const t = line.trim();
  if (!t) return true;
  if (isHighSignalLine(t)) return false;
  return (
    t.startsWith("ok ") ||
    t.startsWith("✔ ") ||
    t.startsWith("✓ ") ||
    t.startsWith("npm notice ") ||
    t.startsWith("Downloading ") ||
    t.startsWith("Progress: resolved ") ||
    t.startsWith("Compiling ") ||
    (t.startsWith("test ") && t.endsWith("... ok"))
  );
}

export function compactLogText(
  raw: string,
  maxTokens?: number,
  workspaceDir?: string,
): OptimizeResult {
  const redaction = redactSecrets(raw);
  const firewall = inspectAndSanitizePromptInjection(redaction.text);
  const cleanText = firewall.text;

  if (looksLikeGitDiff(cleanText)) {
    let diffOut = sliceSemanticGitDiff(cleanText, workspaceDir);
    if (maxTokens) diffOut = enforceTokenBudget(diffOut, maxTokens).text;
    return buildResult(raw, diffOut, "semantic_diff", false, redaction);
  }

  if (looksLikeDiagnostics(cleanText)) {
    let diagOut = groupCompilerDiagnostics(cleanText);
    if (maxTokens) diagOut = enforceTokenBudget(diagOut, maxTokens).text;
    return buildResult(raw, diagOut, "diagnostics_group", false, redaction);
  }

  const cleaned: string[] = [];
  let noiseDropped = 0;

  for (const line of cleanText.split(/\r?\n/)) {
    const afterCr = line.split("\r").pop() ?? line;
    const stripped = afterCr.replace(ANSI_REGEX, "").trimEnd();
    if (isDisposableNoise(stripped)) {
      noiseDropped += 1;
      continue;
    }
    cleaned.push(stripped);
  }

  const order: string[] = [];
  const counts = new Map<string, { count: number; sample: string }>();

  for (const line of cleaned) {
    const key = line.replace(NORM_REGEX, "<N>");
    const existing = counts.get(key);
    if (existing) {
      existing.count += 1;
    } else {
      order.push(key);
      counts.set(key, { count: 1, sample: line });
    }
  }

  const outLines: string[] = [];
  let dedupSaved = 0;
  for (const key of order) {
    const entry = counts.get(key);
    if (!entry) continue;
    if (entry.count > 1) {
      dedupSaved += entry.count - 1;
      outLines.push(`${entry.sample} [x${entry.count} repeated]`);
    } else {
      outLines.push(entry.sample);
    }
  }

  if (noiseDropped > 0 || dedupSaved > 0) {
    outLines.push(
      `[ctxguard: stripped ${noiseDropped} noise lines, collapsed ${dedupSaved} duplicate lines]`,
    );
  }

  let output = outLines.join("\n");
  if (maxTokens) {
    output = enforceTokenBudget(output, maxTokens).text;
  }
  return buildResult(raw, output, "log_compact", false, redaction);
}

function foldJsonValue(val: unknown, depth: number, maxDepth = 3, maxArray = 4): unknown {
  if (typeof val === "string") {
    return val.length > 240 ? `${val.slice(0, 240)}... [truncated ${val.length - 240} chars]` : val;
  }
  if (Array.isArray(val)) {
    if (depth >= maxDepth) return `[Array(${val.length} items)]`;
    if (val.length <= maxArray) {
      return val.map((item) => foldJsonValue(item, depth + 1, maxDepth, maxArray));
    }
    const head = val
      .slice(0, maxArray)
      .map((item) => foldJsonValue(item, depth + 1, maxDepth, maxArray));
    head.push(`... [${val.length - maxArray} more items folded]`);
    return head;
  }
  if (val !== null && typeof val === "object") {
    const entries = Object.entries(val as Record<string, unknown>);
    if (depth >= maxDepth) {
      const keys = entries
        .slice(0, 6)
        .map(([k]) => k)
        .join(", ");
      return `{Object(${entries.length} keys): ${keys}${entries.length > 6 ? ", ..." : ""}}`;
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of entries) {
      out[k] = foldJsonValue(v, depth + 1, maxDepth, maxArray);
    }
    return out;
  }
  return val;
}

export function foldJsonText(raw: string, maxTokens?: number): OptimizeResult {
  const redaction = redactSecrets(raw);
  let output: string;
  let mode = "json_fold";
  try {
    const parsed = JSON.parse(redaction.text);
    const structured = foldStructuredProtocol(parsed);
    if (structured.matched) {
      output = JSON.stringify(structured.result, null, 2);
      mode = "schema_fold";
    } else {
      output = JSON.stringify(foldJsonValue(parsed, 0), null, 2);
    }
  } catch {
    return compactLogText(raw, maxTokens);
  }
  if (maxTokens) {
    output = enforceTokenBudget(output, maxTokens).text;
  }
  return buildResult(raw, output, mode, false, redaction);
}

const CODE_EXTS = new Set([
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".pyi",
  ".rs",
  ".go",
  ".java",
  ".c",
  ".h",
  ".cpp",
  ".cc",
  ".cxx",
  ".hpp",
  ".hh",
  ".hxx",
  ".cs",
  ".sql",
  ".rb",
  ".php",
]);

export function isCodeFile(filePath: string): boolean {
  return CODE_EXTS.has(path.extname(filePath).toLowerCase());
}

/**
 * Fallback brace/indent code outliner preserving signatures, types, imports, and line ranges.
 * When the native Rust `ctxguard-core` binary is built, exact Tree-sitter AST folding is used instead.
 */
export function outlineCodeFallback(filePath: string, source: string, minLines = 60): string {
  const lines = source.split(/\r?\n/);
  if (lines.length < minLines) return source;

  const ext = path.extname(filePath).toLowerCase();
  if (ext === ".py" || ext === ".pyi") {
    return outlinePython(lines);
  }
  return outlineBraceLanguage(lines);
}

function outlinePython(lines: string[]): string {
  const out: string[] = [
    `# [ctxguard: AST skeleton of ${lines.length} lines — request ctx_read_span(start_line, end_line) for full body]`,
  ];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const match = /^(\s*)(?:async\s+)?def\s+/.exec(line);
    out.push(line);
    if (match) {
      const baseIndent = match[1].length;
      const defStart = i + 1;
      let j = i + 1;
      while (j < lines.length) {
        const next = lines[j];
        if (next.trim() !== "") {
          const indentMatch = /^(\s*)/.exec(next);
          const indent = indentMatch ? indentMatch[1].length : 0;
          if (indent <= baseIndent && !next.trimStart().startsWith("#")) break;
        }
        j += 1;
      }
      const bodyLen = j - (i + 1);
      if (bodyLen >= 3) {
        out.push(`${" ".repeat(baseIndent + 4)}... # [L${defStart}-L${j}: ${bodyLen} lines]`);
        i = j;
        continue;
      }
    }
    i += 1;
  }
  return out.join("\n");
}

function outlineBraceLanguage(lines: string[]): string {
  const out: string[] = [
    `// [ctxguard: AST skeleton of ${lines.length} lines — request ctx_read_span(start_line, end_line) for full body]`,
  ];
  const fnPattern =
    /^(export\s+(async\s+)?function\s+|(async\s+)?function\s+|(pub\s+(async\s+)?)?fn\s+|func\s+|(public|private|protected|async)\s+[A-Za-z0-9_]+\s*\()/;

  let i = 0;
  while (i < lines.length) {
    const trimmed = lines[i].trimStart();
    if (fnPattern.test(trimmed) && lines[i].includes("{")) {
      const startLine = i + 1;
      let depth = 0;
      let j = i;
      for (; j < lines.length; j += 1) {
        for (const ch of lines[j]) {
          if (ch === "{") depth += 1;
          else if (ch === "}") depth -= 1;
        }
        if (depth <= 0 && j > i) break;
      }
      const bodyLines = j - i + 1;
      if (depth <= 0 && bodyLines >= 4) {
        const sigPrefix = lines[i].slice(0, lines[i].lastIndexOf("{")).trimEnd();
        out.push(`${sigPrefix} { /* ... L${startLine}-L${j + 1} (${bodyLines} lines) */ }`);
        i = j + 1;
        continue;
      }
    }
    out.push(lines[i]);
    i += 1;
  }
  return out.join("\n");
}

interface CacheEntry {
  sha256: string;
  turn: number;
  lines: string[];
}

/**
 * Phase 4 Adaptive Token Budgeting by turn depth.
 * Keeps earlier prefix turns immutable while tightening caps on deeper turns.
 */
export function adaptiveTokenBudget(turn: number, explicitCap?: number): number {
  let tierCap = 800;
  if (turn <= 5) tierCap = 4000;
  else if (turn <= 15) tierCap = 2000;
  else if (turn <= 25) tierCap = 1200;
  return explicitCap !== undefined ? Math.min(explicitCap, tierCap) : tierCap;
}

export class FallbackEngine {
  private readonly diffCache = new Map<string, CacheEntry>();
  private readonly sessionTurns = new Map<string, number>();

  private resolveTurnBudget(
    sessionId: string,
    explicitCap?: number,
    explicitTurn?: number,
    adaptive = false,
  ): { effectiveCap?: number; resolvedTurn?: number } {
    if (!adaptive && explicitTurn === undefined) {
      return { effectiveCap: explicitCap };
    }
    let turn = explicitTurn;
    if (turn === undefined) {
      turn = (this.sessionTurns.get(sessionId) ?? 0) + 1;
      this.sessionTurns.set(sessionId, turn);
    }
    return {
      effectiveCap: adaptiveTokenBudget(turn, explicitCap),
      resolvedTurn: turn,
    };
  }

  readFile(filePath: string, content: string, options: ReadFileOptions = {}): OptimizeResult {
    const session = options.sessionId ?? "default";
    const { effectiveCap, resolvedTurn } = this.resolveTurnBudget(
      session,
      options.maxTokens,
      options.turn,
      Boolean(options.adaptiveBudget),
    );

    const redaction =
      options.redactSecrets === false
        ? { text: content, redactions_count: 0, redacted_types: [] }
        : redactSecrets(content);
    const safeContent = redaction.text;
    const lines = safeContent.split(/\r?\n/);

    if (options.startLine !== undefined || options.endLine !== undefined) {
      const start = Math.max(1, options.startLine ?? 1);
      const end = Math.min(lines.length, options.endLine ?? lines.length);
      const sliced =
        start <= end
          ? lines
              .slice(start - 1, end)
              .map((l, idx) => `${String(start + idx).padStart(4, " ")} | ${l}`)
              .join("\n")
          : "";
      const finalText = effectiveCap ? enforceTokenBudget(sliced, effectiveCap).text : sliced;
      return buildResult(content, finalText, "span", false, redaction, resolvedTurn, effectiveCap);
    }

    const key = `${session}::${path.resolve(filePath)}`;
    const sha256 = crypto.createHash("sha256").update(safeContent).digest("hex");
    const prev = this.diffCache.get(key);

    if (prev) {
      if (prev.sha256 === sha256) {
        const stub = `[ctxguard: \`${filePath}\` unchanged since turn ${prev.turn} (sha256: ${sha256.slice(0, 12)}, ${lines.length} lines) — reuse version already in context]`;
        return buildResult(
          content,
          stub,
          "diff_unchanged",
          true,
          redaction,
          resolvedTurn,
          effectiveCap,
        );
      }

      if (!options.full) {
        const newTurn = prev.turn + 1;
        const delta = computeLineDelta(filePath, prev.lines, lines);
        this.diffCache.set(key, { sha256, turn: newTurn, lines });
        const finalText = effectiveCap ? enforceTokenBudget(delta, effectiveCap).text : delta;
        return buildResult(
          content,
          finalText,
          "diff_delta",
          true,
          redaction,
          resolvedTurn,
          effectiveCap,
        );
      }
    } else {
      this.diffCache.set(key, { sha256, turn: 1, lines });
    }

    let transformed = safeContent;
    let mode = "full";
    if (!options.full) {
      if (isCodeFile(filePath)) {
        transformed = outlineCodeFallback(filePath, safeContent);
        mode = transformed !== safeContent ? "ast_skeleton" : "passthrough";
      } else if (filePath.toLowerCase().endsWith(".json")) {
        transformed = foldJsonText(safeContent).output;
        mode = "json_fold";
      } else {
        mode = "passthrough";
      }
    }

    if (effectiveCap) {
      transformed = enforceTokenBudget(transformed, effectiveCap).text;
    }

    return buildResult(content, transformed, mode, false, redaction, resolvedTurn, effectiveCap);
  }

  compactLog(
    raw: string,
    maxTokens?: number,
    options?: {
      sessionId?: string;
      turn?: number;
      adaptiveBudget?: boolean;
      workspaceDir?: string;
    },
  ): OptimizeResult {
    const { effectiveCap, resolvedTurn } = this.resolveTurnBudget(
      options?.sessionId ?? "default",
      maxTokens,
      options?.turn,
      Boolean(options?.adaptiveBudget),
    );
    const res = compactLogText(raw, effectiveCap, options?.workspaceDir);
    return {
      ...res,
      turn: resolvedTurn,
      applied_budget: effectiveCap,
    };
  }

  foldJson(
    raw: string,
    maxTokens?: number,
    options?: { sessionId?: string; turn?: number; adaptiveBudget?: boolean },
  ): OptimizeResult {
    const { effectiveCap, resolvedTurn } = this.resolveTurnBudget(
      options?.sessionId ?? "default",
      maxTokens,
      options?.turn,
      Boolean(options?.adaptiveBudget),
    );
    const res = foldJsonText(raw, effectiveCap);
    return {
      ...res,
      turn: resolvedTurn,
      applied_budget: effectiveCap,
    };
  }
}

function computeLineDelta(filePath: string, oldLines: string[], newLines: string[]): string {
  let prefix = 0;
  while (
    prefix < oldLines.length &&
    prefix < newLines.length &&
    oldLines[prefix] === newLines[prefix]
  ) {
    prefix += 1;
  }
  let suffix = 0;
  while (
    suffix + prefix < oldLines.length &&
    suffix + prefix < newLines.length &&
    oldLines[oldLines.length - 1 - suffix] === newLines[newLines.length - 1 - suffix]
  ) {
    suffix += 1;
  }
  const oldEnd = Math.max(prefix, oldLines.length - suffix);
  const newEnd = Math.max(prefix, newLines.length - suffix);
  const ctxStart = Math.max(0, prefix - 2);
  const ctxAfter = Math.min(newLines.length, newEnd + 2);

  const out: string[] = [
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    `@@ -${ctxStart + 1},${oldEnd - ctxStart + (ctxAfter - newEnd)} +${ctxStart + 1},${newEnd - ctxStart + (ctxAfter - newEnd)} @@`,
  ];
  for (const l of newLines.slice(ctxStart, prefix)) out.push(` ${l}`);
  for (const l of oldLines.slice(prefix, oldEnd)) out.push(`-${l}`);
  for (const l of newLines.slice(prefix, newEnd)) out.push(`+${l}`);
  for (const l of newLines.slice(newEnd, ctxAfter)) out.push(` ${l}`);
  return out.join("\n");
}

function buildResult(
  raw: string,
  optimized: string,
  mode: string,
  cacheHit: boolean,
  redaction?: RedactionReport,
  turn?: number,
  appliedBudget?: number,
): OptimizeResult {
  const rawTokens = estimateTokens(raw);
  const keptTokens = estimateTokens(optimized);
  const savedTokens = Math.max(0, rawTokens - keptTokens);
  const reductionPct = rawTokens === 0 ? 0 : Math.round((savedTokens / rawTokens) * 1000) / 10;
  return {
    output: optimized,
    raw_tokens: rawTokens,
    kept_tokens: keptTokens,
    saved_tokens: savedTokens,
    reduction_pct: reductionPct,
    mode,
    cache_hit: cacheHit,
    redactions_count: redaction?.redactions_count ?? 0,
    redacted_types: redaction?.redacted_types ?? [],
    ...(turn !== undefined ? { turn } : {}),
    ...(appliedBudget !== undefined ? { applied_budget: appliedBudget } : {}),
    backend: "ts-fallback",
  };
}
