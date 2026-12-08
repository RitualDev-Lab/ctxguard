import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { CheckpointManager } from "../core/checkpoint.js";
import type { CtxGuardEngine } from "../core/engine.js";
import { createHandoffCapsule, formatHandoffMarkdown } from "../handoff/capsule.js";
import {
  type FleetClientId,
  type FleetClientResult,
  type FleetInitOptions,
  type FleetInitReport,
  SUPPORTED_FLEET_CLIENTS,
  discoverAndWireFleet,
  formatFleetReport,
  verifyClientConfig,
} from "../integrations/fleet.js";
import { SAMPLE_CTXGUARD_TOML } from "../security/policy.js";
import { generateSkillMarkdown } from "../skill/generator.js";

export {
  type FleetClientId,
  type FleetClientResult,
  type FleetInitOptions,
  type FleetInitReport,
  SUPPORTED_FLEET_CLIENTS,
  discoverAndWireFleet,
  formatFleetReport,
  verifyClientConfig,
};

export interface ClaudeHookPayload {
  hook_event_name?: string;
  session_id?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  tool_response?: unknown;
}

export interface ClaudeHookResult {
  continue?: boolean;
  hookSpecificOutput?: {
    hookEventName: string;
    additionalContext?: string;
    permissionDecision?: "allow" | "deny" | "ask";
    updatedInput?: Record<string, unknown>;
  };
}

const NOISY_CMD_PATTERNS = [
  /\b(npm|pnpm|yarn|bun)\s+(test|run\s+(test|build|lint)|install|ci)\b/i,
  /\b(cargo|go)\s+(test|build|check|clippy)\b/i,
  /\b(pytest|python\s+-m\s+(pytest|unittest)|vitest|jest|tsx\s+--test)\b/i,
  /\bgit\s+(diff|log|status)\b/i,
];

/**
 * Check if a shell command is safe and worthwhile to auto-wrap via `ctxguard compact`.
 */
export function shouldWrapBashCommand(command: string): boolean {
  const trimmed = command.trim();
  if (!trimmed || trimmed.includes("ctxguard ")) return false;
  // Skip pipelines containing shell control operators that could alter exit status unless simple.
  if (trimmed.includes(">") || trimmed.includes("&&") || trimmed.includes(";")) return false;
  return NOISY_CMD_PATTERNS.some((re) => re.test(trimmed));
}

/**
 * Process a Claude Code hook JSON payload (PreToolUse or PostToolUse) deterministically.
 */
export async function processClaudeHook(
  payload: ClaudeHookPayload,
  engine: CtxGuardEngine,
): Promise<ClaudeHookResult> {
  const eventName = payload.hook_event_name ?? "PostToolUse";
  const toolName = payload.tool_name ?? "";
  const input = payload.tool_input ?? {};

  if (eventName === "PreToolUse" && toolName === "Bash") {
    const cmd = typeof input.command === "string" ? input.command : "";
    const sid = payload.session_id ?? "claude-hook";
    const cmdDecision = engine.checkCommandPolicy(cmd);
    if (!cmdDecision.allowed) {
      engine.recordAudit({
        session_id: sid,
        action: "hook:pre:bash",
        target: cmd,
        decision: "deny",
      });
      return {
        continue: false,
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "deny",
          additionalContext: cmdDecision.reason ?? "Blocked by ctxguard sandbox policy",
        },
      };
    }

    const breaker = engine.circuit.canExecuteCommand(
      sid,
      cmd,
      engine.policy.max_identical_failures,
      engine.policy.max_session_tokens,
    );
    if (breaker.tripped) {
      engine.recordAudit({
        session_id: sid,
        action: "hook:pre:circuit_breaker",
        target: cmd,
        decision: "deny",
      });
      return {
        continue: false,
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "deny",
          additionalContext: breaker.reason ?? "Retry-loop circuit breaker tripped",
        },
      };
    }

    if (shouldWrapBashCommand(cmd)) {
      const sessionFlag = payload.session_id ? `--session ${payload.session_id} ` : "";
      return {
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "allow",
          updatedInput: {
            ...input,
            command: `ctxguard wrap ${sessionFlag}--max-tokens 2000 -- ${cmd}`,
          },
        },
      };
    }
    return {};
  }

  if (eventName === "PreToolUse" && toolName === "Read") {
    const filePath = typeof input.file_path === "string" ? input.file_path : "";
    if (filePath) {
      const pathDecision = engine.checkPathPolicy(filePath);
      if (!pathDecision.allowed) {
        engine.recordAudit({
          session_id: payload.session_id,
          action: "hook:pre:read",
          target: filePath,
          decision: "deny",
        });
        return {
          continue: false,
          hookSpecificOutput: {
            hookEventName: "PreToolUse",
            permissionDecision: "deny",
            additionalContext: pathDecision.reason ?? "Blocked by ctxguard sandbox policy",
          },
        };
      }
    }
    return {};
  }

  if (
    eventName === "PreToolUse" &&
    (toolName === "Edit" || toolName === "MultiEdit" || toolName === "Write")
  ) {
    const ckpt = new CheckpointManager(engine.rootDir);
    const activeDiff = ckpt.diff();
    if (!activeDiff) {
      ckpt.create(`auto-${toolName.toLowerCase()}`, payload.session_id ?? "claude-hook");
    }
    return {};
  }

  if (eventName === "PreToolUse" && toolName === "Task") {
    const goal =
      typeof input.prompt === "string"
        ? input.prompt.slice(0, 240)
        : typeof input.description === "string"
          ? input.description
          : "Execute delegated sub-agent task";
    const capsule = await createHandoffCapsule(engine.rootDir, engine, {
      goal,
      sessionId: payload.session_id ?? "claude-subagent",
      maxTokens: 900,
    });
    return {
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "allow",
        additionalContext: formatHandoffMarkdown(capsule),
      },
    };
  }

  if (eventName === "PostToolUse" && (toolName === "Bash" || toolName === "Read")) {
    const rawText =
      typeof payload.tool_response === "string"
        ? payload.tool_response
        : JSON.stringify(payload.tool_response ?? "");

    if (toolName === "Bash") {
      const hasFailure = /\b(fail|failed|error|exception|assertionerror)\b/i.test(rawText);
      const ckptDiff = hasFailure ? new CheckpointManager(engine.rootDir).diff() : null;
      const extraDiff = ckptDiff?.has_changes
        ? `\n\n${ckptDiff.summary_markdown}\nRollback hint: use ctx_checkpoint(action="rollback") or 'ctxguard checkpoint rollback'.`
        : "";

      if (rawText.length > 1200) {
        const res = await engine.compactLog(rawText, 1200, "hook:post:bash");
        if (res.saved_tokens > 0) {
          return {
            hookSpecificOutput: {
              hookEventName: "PostToolUse",
              additionalContext: `[ctxguard compressed shell summary: ${res.raw_tokens} -> ${res.kept_tokens} tokens (${res.reduction_pct}% saved)]\n${res.output}${extraDiff}`,
            },
          };
        }
      }

      if (extraDiff) {
        return {
          hookSpecificOutput: {
            hookEventName: "PostToolUse",
            additionalContext: extraDiff.trim(),
          },
        };
      }
    }

    if (toolName === "Read") {
      const filePath = typeof input.file_path === "string" ? input.file_path : "unknown.ts";
      if (rawText.length > 2500) {
        const res = await engine.readFile(
          filePath,
          rawText,
          { sessionId: payload.session_id ?? "claude-hook" },
          `hook:post:read:${filePath}`,
        );
        if (res.saved_tokens > 0) {
          return {
            hookSpecificOutput: {
              hookEventName: "PostToolUse",
              additionalContext: `[ctxguard AST/diff digest for ${filePath}: ${res.raw_tokens} -> ${res.kept_tokens} tokens (${res.reduction_pct}% saved)]\n${res.output}`,
            },
          };
        }
      }
    }
  }

  return {};
}

export interface InstallOptions {
  claudeGlobal?: boolean;
  claudeLocal?: boolean;
  mcpConfig?: boolean;
  skill?: boolean;
  policy?: boolean;
}

/**
 * Install Claude Code `settings.json` hooks, `.mcp.json`, and `SKILL.md` non-destructively.
 */
export function installIntegrations(
  workspaceDir: string,
  options: InstallOptions = { claudeLocal: true, mcpConfig: true, skill: true },
): string[] {
  const updatedFiles: string[] = [];

  if (options.claudeLocal || options.claudeGlobal) {
    const settingsPath = options.claudeGlobal
      ? path.join(os.homedir(), ".claude", "settings.json")
      : path.join(workspaceDir, ".claude", "settings.json");

    fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
    let existing: Record<string, unknown> = {};
    if (fs.existsSync(settingsPath)) {
      try {
        existing = JSON.parse(fs.readFileSync(settingsPath, "utf-8")) as Record<string, unknown>;
      } catch {
        existing = {};
      }
    }

    const hooksObj = (existing.hooks as Record<string, unknown[]> | undefined) ?? {};
    const preHooks = Array.isArray(hooksObj.PreToolUse) ? [...hooksObj.PreToolUse] : [];
    const postHooks = Array.isArray(hooksObj.PostToolUse) ? [...hooksObj.PostToolUse] : [];

    const hasCtxPre = JSON.stringify(preHooks).includes("ctxguard hook");
    if (!hasCtxPre) {
      preHooks.push({
        matcher: "Bash",
        hooks: [{ type: "command", command: "ctxguard hook" }],
      });
    }

    const hasCtxPost = JSON.stringify(postHooks).includes("ctxguard hook");
    if (!hasCtxPost) {
      postHooks.push({
        matcher: "Bash|Read",
        hooks: [{ type: "command", command: "ctxguard hook" }],
      });
    }

    existing.hooks = {
      ...hooksObj,
      PreToolUse: preHooks,
      PostToolUse: postHooks,
    };

    fs.writeFileSync(settingsPath, `${JSON.stringify(existing, null, 2)}\n`, "utf-8");
    updatedFiles.push(settingsPath);
  }

  if (options.mcpConfig) {
    const mcpPath = path.join(workspaceDir, ".mcp.json");
    let mcpObj: Record<string, unknown> = {};
    if (fs.existsSync(mcpPath)) {
      try {
        mcpObj = JSON.parse(fs.readFileSync(mcpPath, "utf-8")) as Record<string, unknown>;
      } catch {
        mcpObj = {};
      }
    }
    const servers = (mcpObj.mcpServers as Record<string, unknown> | undefined) ?? {};
    if (!servers.ctxguard) {
      servers.ctxguard = {
        command: "npx",
        args: ["-y", "@ritualdev-lab/ctxguard", "mcp"],
      };
    }
    mcpObj.mcpServers = servers;
    fs.writeFileSync(mcpPath, `${JSON.stringify(mcpObj, null, 2)}\n`, "utf-8");
    updatedFiles.push(mcpPath);
  }

  if (options.skill) {
    const skillPath = path.join(workspaceDir, "SKILL.md");
    if (!fs.existsSync(skillPath)) {
      fs.writeFileSync(skillPath, generateSkillMarkdown(workspaceDir), "utf-8");
      updatedFiles.push(skillPath);
    }
  }

  if (options.policy) {
    const policyPath = path.join(workspaceDir, "ctxguard.toml");
    if (!fs.existsSync(policyPath)) {
      fs.writeFileSync(policyPath, SAMPLE_CTXGUARD_TOML, "utf-8");
      updatedFiles.push(policyPath);
    }
  }

  return updatedFiles;
}

export const DEFAULT_SKILL_MD = `---
name: ctxguard
description: Token-efficient reading and shell execution using ContextGuard AST skeletons, log deduplication, and SHA-256 diff caching.
---

# ContextGuard Protocol

To prevent prompt cache-read token explosion in multi-turn coding sessions:

1. **Read skeletons before full files**: Prefer \`ctx_read_file\` (or \`ctxguard read <path>\`) on large source files so you receive imports, types, signatures, and \`L<start>-L<end>\` spans.
2. **Fetch targeted spans**: Use \`ctx_read_span(path, start_line, end_line)\` only for the specific function body you need to inspect or edit.
3. **Wrap noisy shell commands**: Run tests, builds, and large diffs through \`ctx_exec\` or \`ctxguard wrap -- <cmd>\` so ANSI escape sequences, spinner progress, and duplicate passing lines are stripped while keeping all errors, warnings, and exit codes.
4. **Respect diff stubs**: When \`ctxguard\` reports that a file is unchanged since an earlier turn, reuse the copy already in conversation history instead of re-reading it.
`;
