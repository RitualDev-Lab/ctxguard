import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { CtxGuardEngine } from "../core/engine.js";
import { estimateUsdSaved } from "../telemetry/metrics.js";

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

/**
 * Evaluates workspace compliance against ctxguard policy & blob thresholds,
 * and compacts noisy failing CI logs into a high-signal PR Markdown report.
 */
export async function evaluateCiGate(options: CiGateOptions = {}): Promise<CiGateResult> {
  const workspaceDir = options.workspaceDir ?? process.cwd();
  const maxBlobBytes = (options.maxBlobKb ?? 512) * 1024;
  const maxLogTokens = options.maxLogTokens ?? 1500;
  const failOnViolation = options.failOnViolation ?? true;

  const engine = new CtxGuardEngine(workspaceDir);
  const violations: CiGateViolation[] = [];

  let logRawTokens = 0;
  let logKeptTokens = 0;
  let logReductionPct = 0;
  let compactedLogText = "";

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

    const files = walkWorkspaceFiles(workspaceDir, workspaceDir);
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
      "## ctxguard CI Context & Security Gate",
      "",
      `- **Status**: ${passed ? "PASSED" : `FAILED (${violations.length} violation(s))`}`,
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

async function postOrUpdatePrComment(
  token: string,
  repoSlug: string,
  prNumber: string,
  bodyMarkdown: string,
): Promise<void> {
  const url = `https://api.github.com/repos/${repoSlug}/issues/${prNumber}/comments`;
  await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ body: bodyMarkdown }),
    signal: AbortSignal.timeout(8000),
  });
}

async function runAsGitHubAction(): Promise<void> {
  const workspaceDir = process.env.GITHUB_WORKSPACE ?? process.cwd();
  const logPath = process.env.INPUT_LOG_PATH || undefined;
  const maxBlobKb = Number.parseInt(process.env["INPUT_MAX-BLOB-KB"] ?? "512", 10) || 512;
  const maxLogTokens = Number.parseInt(process.env["INPUT_MAX-LOG-TOKENS"] ?? "1500", 10) || 1500;
  const failOnViolation =
    (process.env["INPUT_FAIL-ON-VIOLATION"] ?? "true").toLowerCase() !== "false";

  const result = await evaluateCiGate({
    workspaceDir,
    logPath,
    maxBlobKb,
    maxLogTokens,
    failOnViolation,
  });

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
