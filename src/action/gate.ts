import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { CtxGuardEngine } from "../core/engine.js";
import { estimateUsdSaved } from "../telemetry/metrics.js";

export const PR_COMMENT_MARKER = "<!-- ctxguard-ci-gate -->";

export interface CiGateViolation {
  kind: "oversized_blob" | "policy_denied" | "audit_tampered";
  target: string;
  detail: string;
}

export interface CiGateOptions {
  workspaceDir?: string;
  logPath?: string;
  maxBlobKb?: number;
  maxLogTokens?: number;
  failOnViolation?: boolean;
  changedOnly?: boolean;
  baseRef?: string;
}

export interface CiGateResult {
  passed: boolean;
  violations: CiGateViolation[];
  log_raw_tokens: number;
  log_kept_tokens: number;
  log_reduction_pct: number;
  estimated_usd_saved: number;
  summary_markdown: string;
}

const GATE_IGNORE_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "target",
  ".ctxguard",
  "release-dist",
  "__pycache__",
  ".venv",
]);

const GATE_IGNORE_BLOBS = new Set([
  "package-lock.json",
  "pnpm-lock.yaml",
  "Cargo.lock",
  "yarn.lock",
]);

function walkWorkspaceFiles(dir: string, root: string, out: string[] = []): string[] {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!GATE_IGNORE_DIRS.has(entry.name)) {
        walkWorkspaceFiles(path.join(dir, entry.name), root, out);
      }
      continue;
    }
    if (entry.isFile()) {
      out.push(path.relative(root, path.join(dir, entry.name)).replace(/\\/g, "/"));
    }
  }
  return out;
}

function isValidGitRef(ref: string): boolean {
  return (
    ref.length > 0 &&
    ref.length <= 256 &&
    !ref.startsWith("-") &&
    !/\s|\.\./.test(ref) &&
    /^[A-Za-z0-9._\/@^~+-]+$/.test(ref)
  );
}

function getChangedFiles(workspaceDir: string, baseRef?: string): string[] | null {
  const candidates = [
    baseRef?.trim() || "",
    process.env.GITHUB_BASE_REF ? `origin/${process.env.GITHUB_BASE_REF.trim()}` : "",
    "HEAD~1",
  ].filter(Boolean);

  for (const ref of candidates) {
    if (!isValidGitRef(ref)) {
      throw new Error(`Invalid baseRef for git diff: '${ref}'`);
    }
    try {
      const out = execFileSync("git", ["diff", "--name-only", "--diff-filter=ACMR", ref, "HEAD"], {
        cwd: workspaceDir,
        encoding: "utf-8",
        stdio: ["ignore", "pipe", "ignore"],
      });
      return out
        .split(/\r?\n/)
        .map((line) => line.trim().replace(/\\/g, "/"))
        .filter((rel) => {
          if (!rel) return false;
          const parts = rel.split("/");
          if (parts.some((seg) => GATE_IGNORE_DIRS.has(seg))) return false;
          const abs = path.join(workspaceDir, rel);
          return fs.existsSync(abs) && fs.statSync(abs).isFile();
        });
    } catch {
      // Try next fallback ref
    }
  }
  return null;
}

export function formatGitHubAnnotations(violations: CiGateViolation[]): string[] {
  const escapeProp = (s: string) =>
    s
      .replace(/%/g, "%25")
      .replace(/\r/g, "%0D")
      .replace(/\n/g, "%0A")
      .replace(/:/g, "%3A")
      .replace(/,/g, "%2C");
  const escapeData = (s: string) =>
    s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
  return violations.map(
    (v) => `::error file=${escapeProp(v.target)}::[ctxguard:${v.kind}] ${escapeData(v.detail)}`,
  );
}

/**
 * Evaluates workspace compliance against ctxguard policy & blob thresholds,
 * and compacts noisy failing CI logs into a high-signal PR Markdown report.
 */
export async function evaluateCiGate(options: CiGateOptions = {}): Promise<CiGateResult> {
  const workspaceDir = options.workspaceDir ?? process.cwd();
  const maxBlobBytes = (options.maxBlobKb ?? 512) * 1024;
  const maxLogTokens = options.maxLogTokens ?? 1500;
  const failOnViolation = options.failOnViolation ?? true;
  const changedOnly = options.changedOnly ?? false;

  const engine = new CtxGuardEngine(workspaceDir);
  const violations: CiGateViolation[] = [];

  let logRawTokens = 0;
  let logKeptTokens = 0;
  let logReductionPct = 0;
  let compactedLogText = "";
  let scannedScope: "diff" | "workspace" = "workspace";

  try {
    if (options.logPath) {
      const absLog = path.resolve(workspaceDir, options.logPath);
      if (fs.existsSync(absLog)) {
        const rawLog = fs.readFileSync(absLog, "utf-8");
        const res = await engine.compactLog(rawLog, maxLogTokens, "action:ci_log");
        logRawTokens = res.raw_tokens;
        logKeptTokens = res.kept_tokens;
        logReductionPct = res.reduction_pct;
        compactedLogText = res.output;
      }
    }

    const diffFiles = changedOnly ? getChangedFiles(workspaceDir, options.baseRef) : null;
    if (diffFiles !== null) scannedScope = "diff";
    const files = diffFiles ?? walkWorkspaceFiles(workspaceDir, workspaceDir);
    for (const rel of files) {
      const abs = path.join(workspaceDir, rel);
      const base = path.basename(rel);
      const stat = fs.statSync(abs);

      if (!GATE_IGNORE_BLOBS.has(base) && stat.size > maxBlobBytes) {
        const kb = Math.round(stat.size / 1024);
        violations.push({
          kind: "oversized_blob",
          target: rel,
          detail: `${kb}KB exceeds max_blob_kb=${Math.round(maxBlobBytes / 1024)}KB threshold`,
        });
      }

      const policyCheck = engine.checkPathPolicy(rel);
      if (!policyCheck.allowed) {
        violations.push({
          kind: "policy_denied",
          target: rel,
          detail: policyCheck.reason ?? `Blocked by ${policyCheck.rule ?? "ctxguard.toml"}`,
        });
      }
    }

    const audit = engine.audit.verify();
    if (!audit.valid) {
      violations.push({
        kind: "audit_tampered",
        target: ".ctxguard/audit.jsonl",
        detail: audit.reason ?? "HMAC hash chain verification failed",
      });
    }

    const usdSaved = estimateUsdSaved(
      Math.max(0, logRawTokens - logKeptTokens),
      engine.policy.price_per_million_input_usd,
    );
    const passed = !failOnViolation || violations.length === 0;

    const mdLines: string[] = [
      PR_COMMENT_MARKER,
      "## ctxguard CI Context & Security Gate",
      "",
      `- **Status**: ${passed ? "PASSED" : `FAILED (${violations.length} violation(s))`} | **Scope**: ${scannedScope === "diff" ? `changed files (${files.length})` : `workspace (${files.length} files)`}`,
      `- **Blob Threshold**: ${Math.round(maxBlobBytes / 1024)} KB | **Policy Enforcement**: ${engine.policy.enforce_sandbox ? "enabled" : "disabled"}`,
    ];

    if (logRawTokens > 0) {
      mdLines.push(
        `- **CI Log Compaction**: ${logRawTokens.toLocaleString()} -> ${logKeptTokens.toLocaleString()} tokens (**${logReductionPct}% saved**, ~\$${usdSaved.toFixed(4)} est. saved)`,
      );
    }

    if (violations.length > 0) {
      mdLines.push("", "### Policy & Context Violations", "");
      for (const v of violations.slice(0, 20)) {
        mdLines.push(`- \`${v.kind}\` \`${v.target}\`: ${v.detail}`);
      }
    }

    if (compactedLogText.trim()) {
      mdLines.push(
        "",
        "### High-Signal Compacted CI Output",
        "",
        "```text",
        compactedLogText.slice(0, 8000),
        "```",
      );
    }

    return {
      passed,
      violations,
      log_raw_tokens: logRawTokens,
      log_kept_tokens: logKeptTokens,
      log_reduction_pct: logReductionPct,
      estimated_usd_saved: usdSaved,
      summary_markdown: mdLines.join("\n"),
    };
  } finally {
    engine.close();
  }
}

export async function postOrUpdatePrComment(
  token: string,
  repoSlug: string,
  prNumber: string,
  bodyMarkdown: string,
  apiBaseUrl = "https://api.github.com",
): Promise<{ action: "created" | "updated"; commentId?: number }> {
  let base = apiBaseUrl;
  while (base.endsWith("/")) {
    base = base.slice(0, -1);
  }
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  const body = bodyMarkdown.includes(PR_COMMENT_MARKER)
    ? bodyMarkdown
    : `${PR_COMMENT_MARKER}\n${bodyMarkdown}`;

  let existingCommentId: number | undefined;
  try {
    const listUrl = `${base}/repos/${repoSlug}/issues/${prNumber}/comments?per_page=100`;
    const listRes = await fetch(listUrl, {
      method: "GET",
      headers,
      signal: AbortSignal.timeout(8000),
    });
    if (listRes.ok) {
      const comments = (await listRes.json()) as Array<{ id: number; body?: string }>;
      const match = comments.find(
        (c) => typeof c.body === "string" && c.body.includes(PR_COMMENT_MARKER),
      );
      if (match) existingCommentId = match.id;
    }
  } catch {
    // Fall back to creating a new comment if lookup fails
  }

  if (existingCommentId !== undefined) {
    const patchUrl = `${base}/repos/${repoSlug}/issues/comments/${existingCommentId}`;
    const patchRes = await fetch(patchUrl, {
      method: "PATCH",
      headers,
      body: JSON.stringify({ body }),
      signal: AbortSignal.timeout(8000),
    });
    if (!patchRes.ok) {
      throw new Error(`Failed to update PR comment ${existingCommentId}: HTTP ${patchRes.status}`);
    }
    return { action: "updated", commentId: existingCommentId };
  }

  const createUrl = `${base}/repos/${repoSlug}/issues/${prNumber}/comments`;
  const createRes = await fetch(createUrl, {
    method: "POST",
    headers,
    body: JSON.stringify({ body }),
    signal: AbortSignal.timeout(8000),
  });
  if (!createRes.ok) {
    throw new Error(`Failed to create PR comment: HTTP ${createRes.status}`);
  }
  const created = (await createRes.json().catch(() => ({}))) as { id?: number };
  return { action: "created", commentId: created.id };
}

async function runAsGitHubAction(): Promise<void> {
  const workspaceDir = process.env.GITHUB_WORKSPACE ?? process.cwd();
  const logPath = process.env.INPUT_LOG_PATH || undefined;
  const maxBlobKb = Number.parseInt(process.env["INPUT_MAX-BLOB-KB"] ?? "512", 10) || 512;
  const maxLogTokens = Number.parseInt(process.env["INPUT_MAX-LOG-TOKENS"] ?? "1500", 10) || 1500;
  const failOnViolation =
    (process.env["INPUT_FAIL-ON-VIOLATION"] ?? "true").toLowerCase() !== "false";
  const changedOnly = (process.env["INPUT_CHANGED-ONLY"] ?? "false").toLowerCase() === "true";
  const baseRef = process.env["INPUT_BASE-REF"] || undefined;
  const annotate = (process.env.INPUT_ANNOTATE ?? "true").toLowerCase() !== "false";

  const result = await evaluateCiGate({
    workspaceDir,
    logPath,
    maxBlobKb,
    maxLogTokens,
    failOnViolation,
    changedOnly,
    baseRef,
  });

  if (annotate && result.violations.length > 0) {
    for (const line of formatGitHubAnnotations(result.violations)) {
      console.log(line);
    }
  }

  const stepSummary = process.env.GITHUB_STEP_SUMMARY;
  if (stepSummary) {
    fs.appendFileSync(stepSummary, `${result.summary_markdown}\n`, "utf-8");
  }

  const outFile = process.env.GITHUB_OUTPUT;
  if (outFile) {
    fs.appendFileSync(
      outFile,
      `${[
        `reduction-pct=${result.log_reduction_pct}`,
        `violations-count=${result.violations.length}`,
        `usd-saved=${result.estimated_usd_saved}`,
      ].join("\n")}\n`,
      "utf-8",
    );
  }

  const shouldComment = (process.env["INPUT_COMMENT-PR"] ?? "false").toLowerCase() === "true";
  const token = process.env["INPUT_GITHUB-TOKEN"] ?? process.env.GITHUB_TOKEN;
  const repoSlug = process.env.GITHUB_REPOSITORY;
  let prNumber = process.env["INPUT_PR-NUMBER"] ?? "";
  if (!prNumber && process.env.GITHUB_EVENT_PATH && fs.existsSync(process.env.GITHUB_EVENT_PATH)) {
    try {
      const ev = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, "utf-8")) as {
        pull_request?: { number?: number };
      };
      if (ev.pull_request?.number) prNumber = String(ev.pull_request.number);
    } catch {
      // Ignore missing PR context.
    }
  }
  if (shouldComment && token && repoSlug && prNumber) {
    await postOrUpdatePrComment(token, repoSlug, prNumber, result.summary_markdown);
  }

  console.log(result.summary_markdown);
  if (!result.passed) {
    process.exit(1);
  }
}

const isEntrypoint =
  typeof process.argv[1] === "string" &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntrypoint) {
  runAsGitHubAction().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
