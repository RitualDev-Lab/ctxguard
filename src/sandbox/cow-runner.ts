import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { CtxGuardEngine } from "../core/engine.js";

export interface CowSandboxOptions {
  sessionId?: string;
  userId?: string;
  maxTokens?: number;
  timeoutMs?: number;
  allowNetwork?: boolean;
  applyOnSuccess?: boolean;
  applyChanges?: boolean;
}

export interface CowSandboxResult {
  sandbox_id: string;
  passed: boolean;
  exit_code: number;
  network_isolated: boolean;
  patch_applied: boolean;
  changed_files: string[];
  added_files: string[];
  deleted_files: string[];
  patchset: string;
  compacted_output: string;
  raw_tokens: number;
  kept_tokens: number;
  saved_tokens: number;
  reduction_pct: number;
  blocked_reason?: string;
}

const SKIP_COPY_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "target",
  ".ctxguard",
  ".next",
  "__pycache__",
  ".venv",
]);

function hashBuffer(buf: Buffer): string {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function collectRelativeFiles(rootDir: string): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    if (!fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (!SKIP_COPY_DIRS.has(entry.name)) {
          walk(path.join(dir, entry.name));
        }
        continue;
      }
      if (entry.isFile()) {
        out.push(path.relative(rootDir, path.join(dir, entry.name)).replace(/\\/g, "/"));
      }
    }
  };
  walk(rootDir);
  return out.sort();
}

function renderPatchLines(rel: string, before: string, after: string): string {
  const bLines = before.split(/\r?\n/);
  const aLines = after.split(/\r?\n/);
  const out = [`--- a/${rel}`, `+++ b/${rel}`];
  const limit = Math.max(bLines.length, aLines.length);
  let shown = 0;
  for (let i = 0; i < limit; i += 1) {
    if (bLines[i] !== aLines[i]) {
      if (bLines[i] !== undefined) out.push(`@@ L${i + 1} @@ -${bLines[i]}`);
      if (aLines[i] !== undefined) out.push(`@@ L${i + 1} @@ +${aLines[i]}`);
      shown += 1;
      if (shown >= 8) break;
    }
  }
  return out.join("\n");
}

function createEphemeralOverlay(
  workspaceDir: string,
  sandboxDir: string,
  engine: CtxGuardEngine,
): Map<string, { sha256: string; size: number }> {
  const baseline = new Map<string, { sha256: string; size: number }>();
  for (const rel of collectRelativeFiles(workspaceDir)) {
    // Strip denied_paths (e.g. .env*, .ssh, credentials.json) from the ephemeral sandbox tree.
    if (!engine.checkPathPolicy(rel).allowed) continue;
    const src = path.join(workspaceDir, rel);
    const dst = path.join(sandboxDir, rel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    const data = fs.readFileSync(src);
    fs.writeFileSync(dst, data);
    baseline.set(rel, { sha256: hashBuffer(data), size: data.length });
  }

  // Expose workspace node_modules read-only/junctioned when present so scripts/tests still run fast.
  const srcNodeModules = path.join(workspaceDir, "node_modules");
  const dstNodeModules = path.join(sandboxDir, "node_modules");
  if (fs.existsSync(srcNodeModules) && !fs.existsSync(dstNodeModules)) {
    try {
      fs.symlinkSync(
        srcNodeModules,
        dstNodeModules,
        process.platform === "win32" ? "junction" : "dir",
      );
    } catch {
      // Optional optimization when OS permissions disallow symlinks
    }
  }

  return baseline;
}

/**
 * Execute a risky shell or test command inside an isolated ephemeral Copy-on-Write overlay
 * governed by unified sandbox/network policies before mutating the developer's workspace.
 */
export async function runCowSandboxedCommand(
  workspaceDir: string,
  command: string,
  engine: CtxGuardEngine,
  options: CowSandboxOptions = {},
): Promise<CowSandboxResult> {
  const sid = options.sessionId ?? "cow-sandbox";
  const allowNetwork = options.allowNetwork ?? engine.policy.sandbox_allow_network ?? false;
  const cmdPolicy = engine.checkCommandPolicy(command);
  if (!cmdPolicy.allowed) {
    engine.recordAudit({
      actor: options.userId,
      session_id: sid,
      source: "agentshield",
      action: "sandbox:cow_exec",
      target: command,
      decision: "deny",
    });
    return {
      sandbox_id: "denied",
      passed: false,
      exit_code: 1,
      network_isolated: !allowNetwork,
      patch_applied: false,
      changed_files: [],
      added_files: [],
      deleted_files: [],
      patchset: "",
      compacted_output: `[ctxguard sandbox blocked] ${cmdPolicy.reason ?? command}`,
      raw_tokens: 0,
      kept_tokens: 0,
      saved_tokens: 0,
      reduction_pct: 0,
      blocked_reason: cmdPolicy.reason,
    };
  }

  if (!allowNetwork && /\b(curl|wget|nc|ncat|ssh|scp|invoke-webrequest|iwr)\b/i.test(command)) {
    const reason = "Outbound network client blocked under allow_network=false CoW sandbox policy";
    engine.recordAudit({
      actor: options.userId,
      session_id: sid,
      source: "agentshield",
      action: "sandbox:cow_network",
      target: command,
      decision: "deny",
    });
    return {
      sandbox_id: "denied-net",
      passed: false,
      exit_code: 1,
      network_isolated: true,
      patch_applied: false,
      changed_files: [],
      added_files: [],
      deleted_files: [],
      patchset: "",
      compacted_output: `[ctxguard CoW network policy blocked] ${reason}`,
      raw_tokens: 0,
      kept_tokens: 0,
      saved_tokens: 0,
      reduction_pct: 0,
      blocked_reason: reason,
    };
  }

  const sandboxId = `cow-${Date.now()}-${crypto.randomBytes(3).toString("hex")}`;
  const sandboxDir = fs.mkdtempSync(path.join(os.tmpdir(), `ctxguard-${sandboxId}-`));

  try {
    const baseline = createEphemeralOverlay(workspaceDir, sandboxDir, engine);
    const localCommand = engine.vault.rehydrateForExec(command, sid).text;
    const childEnv: NodeJS.ProcessEnv = {
      ...process.env,
      CTXGUARD_SANDBOX_ID: sandboxId,
      CTXGUARD_SANDBOX_ISOLATED: "1",
      ...(allowNetwork
        ? {}
        : {
            HTTP_PROXY: "http://127.0.0.1:0",
            HTTPS_PROXY: "http://127.0.0.1:0",
            ALL_PROXY: "http://127.0.0.1:0",
            NO_PROXY: "",
          }),
    };

    const timeout = options.timeoutMs ?? 30000;
    const execRes = await new Promise<{ code: number; stdout: string; stderr: string }>(
      (resolve) => {
        const child = spawn(localCommand, {
          cwd: sandboxDir,
          env: childEnv,
          shell: true,
          stdio: ["ignore", "pipe", "pipe"],
        });
        let stdout = "";
        let stderr = "";
        const timer = setTimeout(() => {
          child.kill();
        }, timeout);

        child.stdout.on("data", (d) => {
          stdout += d.toString();
        });
        child.stderr.on("data", (d) => {
          stderr += d.toString();
        });
        child.on("close", (code) => {
          clearTimeout(timer);
          resolve({ code: code ?? 1, stdout, stderr });
        });
      },
    );

    const afterFiles = new Set(collectRelativeFiles(sandboxDir));
    const changedFiles: string[] = [];
    const addedFiles: string[] = [];
    const deletedFiles: string[] = [];
    const patchHunks: string[] = [];

    for (const [rel, baseMeta] of baseline.entries()) {
      if (!afterFiles.has(rel)) {
        deletedFiles.push(rel);
        patchHunks.push(`--- a/${rel}\n+++ /dev/null\n@@ deleted @@`);
        continue;
      }
      const afterBuf = fs.readFileSync(path.join(sandboxDir, rel));
      if (hashBuffer(afterBuf) !== baseMeta.sha256) {
        changedFiles.push(rel);
        const origPath = path.join(workspaceDir, rel);
        const origText = fs.existsSync(origPath) ? fs.readFileSync(origPath, "utf-8") : "";
        patchHunks.push(renderPatchLines(rel, origText, afterBuf.toString("utf-8")));
      }
    }

    for (const rel of afterFiles) {
      if (!baseline.has(rel) && engine.checkPathPolicy(rel).allowed) {
        addedFiles.push(rel);
        const addedText = fs.readFileSync(path.join(sandboxDir, rel), "utf-8");
        patchHunks.push(renderPatchLines(rel, "", addedText));
      }
    }

    const passed = execRes.code === 0;
    const shouldApply =
      Boolean(options.applyChanges) || (Boolean(options.applyOnSuccess) && passed);
    if (shouldApply) {
      for (const rel of [...changedFiles, ...addedFiles]) {
        if (!engine.checkPathPolicy(rel).allowed) continue;
        const dst = path.join(workspaceDir, rel);
        fs.mkdirSync(path.dirname(dst), { recursive: true });
        fs.copyFileSync(path.join(sandboxDir, rel), dst);
      }
      for (const rel of deletedFiles) {
        if (!engine.checkPathPolicy(rel).allowed) continue;
        fs.rmSync(path.join(workspaceDir, rel), { force: true });
      }
    }

    const combined = [execRes.stdout, execRes.stderr].filter(Boolean).join("\n");
    const compacted = await engine.compactLog(
      combined,
      options.maxTokens ?? engine.policy.default_max_tokens ?? 2000,
      `cow:${command}`,
      options.userId,
      sid,
    );

    engine.recordAudit({
      actor: options.userId,
      session_id: sid,
      source: "agentshield",
      action: "sandbox:cow_exec",
      target: command,
      decision: passed ? "allow" : "deny",
      redactions_count: compacted.redactions_count ?? 0,
      raw_tokens: compacted.raw_tokens,
      kept_tokens: compacted.kept_tokens,
    });

    return {
      sandbox_id: sandboxId,
      passed,
      exit_code: execRes.code,
      network_isolated: !allowNetwork,
      patch_applied: shouldApply,
      changed_files: changedFiles,
      added_files: addedFiles,
      deleted_files: deletedFiles,
      patchset: patchHunks.slice(0, 12).join("\n"),
      compacted_output: compacted.output,
      raw_tokens: compacted.raw_tokens,
      kept_tokens: compacted.kept_tokens,
      saved_tokens: compacted.saved_tokens,
      reduction_pct: compacted.reduction_pct,
    };
  } finally {
    fs.rmSync(sandboxDir, { recursive: true, force: true });
  }
}
