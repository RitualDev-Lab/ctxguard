import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { CtxGuardEngine } from "../core/engine.js";
import { enforceTokenBudget, estimateTokens } from "../core/ts-fallback.js";
import { PersistentSemanticIndex, computeWorkspaceStateKey } from "../index/semantic-index.js";
import { sliceSemanticGitDiff } from "../payload/git-diff.js";
import { redactSecrets } from "../security/redact.js";
import { resolveInstallSecret, timingSafeEqualHex } from "../security/secret.js";

export interface HandoffCapsule {
  version: number;
  capsule_id: string;
  created_at: string;
  session_id: string;
  goal: string;
  commit_sha: string;
  index_key: string;
  dirty_files: string[];
  modified_symbols: string[];
  semantic_diff: string;
  recent_failures: string[];
  redactions_count: number;
  capsule_hmac: string;
}

function computeCapsuleHmac(
  unsigned: Omit<HandoffCapsule, "capsule_hmac">,
  secret: string,
): string {
  const canonical = JSON.stringify({
    version: unsigned.version,
    capsule_id: unsigned.capsule_id,
    created_at: unsigned.created_at,
    session_id: unsigned.session_id,
    goal: unsigned.goal,
    commit_sha: unsigned.commit_sha,
    index_key: unsigned.index_key,
    dirty_files: unsigned.dirty_files,
    modified_symbols: unsigned.modified_symbols,
    semantic_diff: unsigned.semantic_diff,
    recent_failures: unsigned.recent_failures,
    redactions_count: unsigned.redactions_count,
  });
  return crypto.createHmac("sha256", secret).update(canonical).digest("hex");
}

function readGitDiff(workspaceDir: string): { dirtyFiles: string[]; diffText: string } {
  try {
    const status = execFileSync("git", ["status", "--porcelain"], {
      cwd: workspaceDir,
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    const dirtyFiles = status
      .split(/\r?\n/)
      .map((l) => l.slice(3).trim())
      .filter(Boolean);
    const diffText = execFileSync("git", ["diff"], {
      cwd: workspaceDir,
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    return { dirtyFiles, diffText };
  } catch {
    return { dirtyFiles: [], diffText: "" };
  }
}

/**
 * Generates a compact, secret-redacted, HMAC-signed Sub-Agent Context Handoff Capsule
 * containing modified AST diffs, touched symbols, and failure signatures.
 */
export async function createHandoffCapsule(
  workspaceDir: string,
  engine: CtxGuardEngine,
  options: { goal?: string; sessionId?: string; maxTokens?: number; secret?: string } = {},
): Promise<HandoffCapsule> {
  const sessionId = options.sessionId ?? "default";
  const maxTokens = options.maxTokens ?? 1200;
  const state = computeWorkspaceStateKey(workspaceDir);
  const { dirtyFiles, diffText } = readGitDiff(workspaceDir);

  const semanticIndex = new PersistentSemanticIndex(workspaceDir);
  const snap = await semanticIndex.refresh();

  const modifiedSymbols: string[] = [];
  for (const rel of dirtyFiles) {
    const fRec = snap.files[rel.replace(/\\/g, "/")];
    if (fRec) {
      for (const s of fRec.symbols.slice(0, 8)) {
        modifiedSymbols.push(`${fRec.file}:${s.start_line} ${s.signature}`);
      }
    }
  }

  let redactionsCount = 0;
  const redactedGoal = redactSecrets(options.goal ?? "Continue current workspace task cleanly.");
  redactionsCount += redactedGoal.redactions_count;

  const slicedDiffRaw = diffText ? sliceSemanticGitDiff(diffText, workspaceDir) : "";
  const redactedDiff = redactSecrets(slicedDiffRaw);
  redactionsCount += redactedDiff.redactions_count;

  const budgetedDiff = enforceTokenBudget(
    redactedDiff.text,
    Math.max(250, Math.floor(maxTokens * 0.55)),
  ).text;

  // Extract normalized failure traces from circuit breaker or recent metrics/audit logs
  const failureNotes: string[] = [];
  const cbPath = path.join(workspaceDir, ".ctxguard", "circuit.json");
  if (fs.existsSync(cbPath)) {
    try {
      const cb = JSON.parse(fs.readFileSync(cbPath, "utf-8")) as Record<
        string,
        { last_signature?: string; consecutive_same_failure?: number }
      >;
      for (const [sid, info] of Object.entries(cb)) {
        if (info.last_signature && (info.consecutive_same_failure ?? 0) > 0) {
          const redSig = redactSecrets(info.last_signature);
          redactionsCount += redSig.redactions_count;
          failureNotes.push(`[${sid}] failed x${info.consecutive_same_failure}: ${redSig.text}`);
        }
      }
    } catch {
      // Ignore malformed circuit file.
    }
  }

  const secret = options.secret ?? resolveInstallSecret("CTXGUARD_AUDIT_SECRET", "handoff-capsule");
  const unsigned: Omit<HandoffCapsule, "capsule_hmac"> = {
    version: 1,
    capsule_id: crypto.randomBytes(6).toString("hex"),
    created_at: new Date().toISOString(),
    session_id: sessionId,
    goal: redactedGoal.text,
    commit_sha: state.commitSha,
    index_key: state.indexKey,
    dirty_files: dirtyFiles.slice(0, 20),
    modified_symbols: modifiedSymbols.slice(0, 16),
    semantic_diff: budgetedDiff,
    recent_failures: failureNotes.slice(0, 6),
    redactions_count: redactionsCount,
  };

  const capsule: HandoffCapsule = {
    ...unsigned,
    capsule_hmac: computeCapsuleHmac(unsigned, secret),
  };

  engine.recordAudit({
    session_id: sessionId,
    action: "handoff:create",
    target: capsule.capsule_id,
    decision: "allow",
    redactions_count: redactionsCount,
    raw_tokens: estimateTokens(diffText),
    kept_tokens: estimateTokens(JSON.stringify(capsule)),
  });

  return capsule;
}

export function verifyHandoffCapsule(
  capsule: HandoffCapsule,
  secret = resolveInstallSecret("CTXGUARD_AUDIT_SECRET", "handoff-capsule"),
): { valid: boolean; reason?: string } {
  const { capsule_hmac, ...unsigned } = capsule;
  const expected = computeCapsuleHmac(unsigned, secret);
  if (!timingSafeEqualHex(expected, capsule_hmac)) {
    return { valid: false, reason: "Capsule HMAC verification failed (tampered or wrong secret)" };
  }
  return { valid: true };
}

export function formatHandoffMarkdown(capsule: HandoffCapsule): string {
  const lines = [
    `[ctxguard Handoff Capsule id=${capsule.capsule_id} index=${capsule.index_key}]`,
    `Goal: ${capsule.goal}`,
    `Commit: ${capsule.commit_sha} | Dirty files (${capsule.dirty_files.length}): ${capsule.dirty_files.join(", ") || "none"}`,
  ];
  if (capsule.modified_symbols.length > 0) {
    lines.push("Touched AST Symbols:", ...capsule.modified_symbols.map((s) => `- ${s}`));
  }
  if (capsule.recent_failures.length > 0) {
    lines.push("Failing Command Signatures:", ...capsule.recent_failures.map((f) => `- ${f}`));
  }
  if (capsule.semantic_diff.trim()) {
    lines.push("Semantic Diff Digest:", capsule.semantic_diff);
  }
  lines.push(
    `HMAC: ${capsule.capsule_hmac.slice(0, 16)}... (redacted=${capsule.redactions_count})`,
  );
  return lines.join("\n");
}
