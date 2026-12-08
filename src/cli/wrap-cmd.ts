import { spawn } from "node:child_process";
import type { CtxGuardEngine } from "../core/engine.js";
import { getFlagValue, getNumFlag } from "./helpers.js";

const SHELL_OPERATOR_RE = /[&|;<>()$`\r\n]/;

function canRunWithoutShell(cmdArgs: string[]): boolean {
  if (cmdArgs.length === 0) return false;
  return !cmdArgs.some((arg) => SHELL_OPERATOR_RE.test(arg));
}

export async function runWrapCommand(args: string[], engine: CtxGuardEngine): Promise<number> {
  const sepIdx = args.indexOf("--");
  const flagSlice = sepIdx >= 0 ? args.slice(0, sepIdx) : [];
  const cmdArgs = sepIdx >= 0 ? args.slice(sepIdx + 1) : args;

  const maxTokens = getNumFlag(flagSlice, "--max-tokens") ?? 2000;
  const sessionId = getFlagValue(flagSlice, "--session") ?? "cli";
  const turn = getNumFlag(flagSlice, "--turn");
  const adaptive = flagSlice.includes("--adaptive");
  const showStats = flagSlice.includes("--stats");

  if (cmdArgs.length === 0) {
    console.error("Usage: ctxguard wrap [--max-tokens N] -- <command...>");
    return 1;
  }

  const fullCmd = cmdArgs.join(" ");
  const policyDecision = engine.checkCommandPolicy(fullCmd);
  if (!policyDecision.allowed) {
    engine.recordAudit({
      session_id: sessionId,
      action: "cli:wrap",
      target: fullCmd,
      decision: "deny",
    });
    console.error(`[ctxguard sandbox blocked] ${policyDecision.reason ?? fullCmd}`);
    return 1;
  }

  const breaker = engine.circuit.canExecuteCommand(
    sessionId,
    fullCmd,
    engine.policy.max_identical_failures,
    engine.policy.max_session_tokens,
  );
  if (breaker.tripped) {
    engine.recordAudit({
      session_id: sessionId,
      action: "cli:circuit_breaker",
      target: fullCmd,
      decision: "deny",
    });
    console.error(`[ctxguard circuit-breaker] ${breaker.reason ?? "Runaway retry loop stopped"}`);
    return 1;
  }

  if (flagSlice.includes("--cow")) {
    const cowRes = await engine.runInCowSandbox(fullCmd, {
      sessionId,
      userId: getFlagValue(flagSlice, "--user"),
      maxTokens,
      allowNetwork: flagSlice.includes("--allow-network"),
      applyOnSuccess: flagSlice.includes("--apply"),
    });
    if (cowRes.compacted_output) {
      process.stdout.write(`${cowRes.compacted_output}\n`);
    }
    if (showStats || cowRes.patchset) {
      process.stderr.write(
        `[ctxguard CoW sandbox=${cowRes.sandbox_id}] passed=${cowRes.passed} changed=${cowRes.changed_files.length} added=${cowRes.added_files.length} applied=${cowRes.patch_applied}\n`,
      );
    }
    return cowRes.exit_code;
  }

  const wrapTimeoutMs =
    getNumFlag(flagSlice, "--timeout") ??
    (Number.parseInt(process.env.CTXGUARD_WRAP_TIMEOUT_MS ?? "", 10) || 60_000);
  const maxWrapOutputBytes = 10 * 1024 * 1024;
  const directArgv = canRunWithoutShell(cmdArgs);
  const prepared = directArgv
    ? null
    : engine.vault.prepareShellExec(fullCmd, sessionId, process.env);
  const safeArgs = directArgv
    ? cmdArgs.map((arg) => engine.vault.rehydrateForExec(arg, sessionId).text)
    : [];

  const result = await new Promise<{
    code: number;
    stdout: string;
    stderr: string;
    timedOut: boolean;
    truncated: boolean;
  }>((resolve) => {
    const child = directArgv
      ? spawn(safeArgs[0], safeArgs.slice(1), {
          cwd: process.cwd(),
          shell: false,
          stdio: ["inherit", "pipe", "pipe"],
        })
      : spawn(prepared?.command ?? fullCmd, {
          cwd: process.cwd(),
          env: prepared?.env ?? process.env,
          shell: true,
          stdio: ["inherit", "pipe", "pipe"],
        });
    let stdout = "";
    let stderr = "";
    let totalBytes = 0;
    let timedOut = false;
    let truncated = false;
    const timer = setTimeout(() => {
      timedOut = true;
      if (!child.killed) child.kill();
    }, wrapTimeoutMs);

    const appendBounded = (chunk: Buffer, isErr: boolean) => {
      if (truncated) return;
      if (totalBytes + chunk.length > maxWrapOutputBytes) {
        const remaining = Math.max(0, maxWrapOutputBytes - totalBytes);
        if (remaining > 0) {
          const slice = chunk.subarray(0, remaining).toString("utf-8");
          if (isErr) stderr += slice;
          else stdout += slice;
          totalBytes += remaining;
        }
        truncated = true;
        stderr += `\n[ctxguard wrap: output truncated at ${maxWrapOutputBytes} bytes]`;
        return;
      }
      totalBytes += chunk.length;
      if (isErr) stderr += chunk.toString("utf-8");
      else stdout += chunk.toString("utf-8");
    };

    child.stdout.on("data", (d: Buffer) => appendBounded(d, false));
    child.stderr.on("data", (d: Buffer) => appendBounded(d, true));
    child.on("error", (err) => {
      clearTimeout(timer);
      resolve({ code: 1, stdout, stderr: `${stderr}\n${err.message}`.trim(), timedOut, truncated });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code: code ?? 1, stdout, stderr, timedOut, truncated });
    });
  });

  if (result.timedOut) {
    result.stderr = `${result.stderr}\n[ctxguard wrap: timed out after ${wrapTimeoutMs}ms]`.trim();
    result.code = result.code === 0 ? 124 : result.code;
  }

  const combined = [result.stdout, result.stderr].filter(Boolean).join("\n");
  const compacted = await engine.compactLog(
    combined,
    maxTokens,
    fullCmd,
    undefined,
    sessionId,
    turn,
    adaptive,
  );
  const effectiveMax = adaptive ? (compacted.applied_budget ?? maxTokens) : maxTokens;

  engine.circuit.recordCommandOutcome(
    sessionId,
    fullCmd,
    result.code,
    compacted.output,
    compacted.kept_tokens,
    engine.policy.max_identical_failures,
    engine.policy.max_session_tokens,
  );
  engine.recordAudit({
    session_id: sessionId,
    action: "cli:wrap",
    target: fullCmd,
    decision: "allow",
    redactions_count: compacted.redactions_count ?? 0,
    raw_tokens: compacted.raw_tokens,
    kept_tokens: compacted.kept_tokens,
  });

  if (compacted.output) {
    process.stdout.write(`${compacted.output}\n`);
  }
  if (showStats) {
    process.stderr.write(
      `[ctxguard] backend=${compacted.backend} mode=${compacted.mode} raw=${compacted.raw_tokens} kept=${compacted.kept_tokens} saved=${compacted.saved_tokens} (${compacted.reduction_pct}%) budget=${effectiveMax}${turn !== undefined ? ` turn=${turn}` : ""}\n`,
    );
  }
  return result.code;
}
