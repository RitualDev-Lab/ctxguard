import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { CtxGuardEngine } from "../core/engine.js";

function resolveSafePath(workspaceDir: string, targetPath: string): string {
  const root = path.resolve(workspaceDir);
  const resolved = path.resolve(root, targetPath);
  const rel = path.relative(root, resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Path escapes workspace boundary: ${targetPath}`);
  }
  return resolved;
}

export function createCtxGuardMcpServer(workspaceDir = process.cwd()): {
  server: McpServer;
  engine: CtxGuardEngine;
  start: () => Promise<void>;
  stop: () => Promise<void>;
} {
  const engine = new CtxGuardEngine(workspaceDir);
  const server = new McpServer({
    name: "ctxguard-mcp",
    version: "0.1.0",
  });

  server.tool(
    "ctx_read_file",
    "Read a source/config file with Tree-sitter AST skeletons, SHA-256 session diff caching, and token budgeting to prevent cache-read bloat.",
    {
      path: z.string().describe("File path relative to workspace root"),
      session_id: z.string().optional().describe("Session identifier for diff caching"),
      max_tokens: z.number().int().positive().optional().describe("Optional max token cap"),
      full: z.boolean().optional().describe("Return full raw content instead of AST skeleton"),
    },
    async ({ path: reqPath, session_id, max_tokens, full }) => {
      const policyDecision = engine.checkPathPolicy(reqPath);
      if (!policyDecision.allowed) {
        engine.recordAudit({
          session_id: session_id ?? "mcp",
          action: "mcp:read_file",
          target: reqPath,
          decision: "deny",
        });
        return {
          content: [
            {
              type: "text",
              text: `[ctxguard policy denied] ${policyDecision.reason ?? reqPath}`,
            },
          ],
          isError: true,
        };
      }
      const absPath = resolveSafePath(workspaceDir, reqPath);
      const content = fs.readFileSync(absPath, "utf-8");
      const res = await engine.readFile(
        reqPath,
        content,
        { sessionId: session_id ?? "mcp", maxTokens: max_tokens, full },
        `mcp:read:${reqPath}`,
      );
      engine.recordAudit({
        session_id: session_id ?? "mcp",
        action: "mcp:read_file",
        target: reqPath,
        decision: "allow",
        redactions_count: res.redactions_count ?? 0,
        raw_tokens: res.raw_tokens,
        kept_tokens: res.kept_tokens,
      });
      return {
        content: [
          {
            type: "text",
            text: `${res.output}\n\n[ctxguard mode=${res.mode} raw=${res.raw_tokens} kept=${res.kept_tokens} saved=${res.saved_tokens} (${res.reduction_pct}%) redacted=${res.redactions_count ?? 0}]`,
          },
        ],
      };
    },
  );

  server.tool(
    "ctx_read_span",
    "Read a specific inclusive 1-based line range from a file after inspecting an AST skeleton.",
    {
      path: z.string().describe("File path relative to workspace root"),
      start_line: z.number().int().positive().describe("Start line (1-based)"),
      end_line: z.number().int().positive().describe("End line (1-based)"),
      max_tokens: z.number().int().positive().optional().describe("Optional max token cap"),
    },
    async ({ path: reqPath, start_line, end_line, max_tokens }) => {
      const policyDecision = engine.checkPathPolicy(reqPath);
      if (!policyDecision.allowed) {
        engine.recordAudit({
          action: "mcp:read_span",
          target: reqPath,
          decision: "deny",
        });
        return {
          content: [
            { type: "text", text: `[ctxguard policy denied] ${policyDecision.reason ?? reqPath}` },
          ],
          isError: true,
        };
      }
      const absPath = resolveSafePath(workspaceDir, reqPath);
      const content = fs.readFileSync(absPath, "utf-8");
      const res = await engine.readFile(
        reqPath,
        content,
        { startLine: start_line, endLine: end_line, maxTokens: max_tokens },
        `mcp:span:${reqPath}`,
      );
      engine.recordAudit({
        action: "mcp:read_span",
        target: reqPath,
        decision: "allow",
        redactions_count: res.redactions_count ?? 0,
        raw_tokens: res.raw_tokens,
        kept_tokens: res.kept_tokens,
      });
      return {
        content: [{ type: "text", text: res.output }],
      };
    },
  );

  server.tool(
    "ctx_exec",
    "Execute a workspace command through the ctxguard shell proxy: strips ANSI/spinner/test noise, deduplicates repeated lines, checks loop circuit breakers, and enforces a token budget.",
    {
      command: z.string().describe("Shell command to execute inside workspace"),
      session_id: z
        .string()
        .optional()
        .describe("Session identifier for loop circuit breaking and turn budgeting"),
      max_tokens: z
        .number()
        .int()
        .positive()
        .optional()
        .describe("Maximum output token budget (default: 2000)"),
      timeout_ms: z
        .number()
        .int()
        .positive()
        .optional()
        .describe("Command timeout in milliseconds (default: 30000)"),
    },
    async ({ command, session_id, max_tokens, timeout_ms }) => {
      const sid = session_id ?? "mcp";
      const policyDecision = engine.checkCommandPolicy(command);
      if (!policyDecision.allowed) {
        engine.recordAudit({
          session_id: sid,
          action: "mcp:exec",
          target: command,
          decision: "deny",
        });
        return {
          content: [
            {
              type: "text",
              text: `[ctxguard sandbox blocked] ${policyDecision.reason ?? command}`,
            },
          ],
          isError: true,
        };
      }

      const breaker = engine.circuit.canExecuteCommand(
        sid,
        command,
        engine.policy.max_identical_failures,
        engine.policy.max_session_tokens,
      );
      if (breaker.tripped) {
        engine.recordAudit({
          session_id: sid,
          action: "mcp:circuit_breaker",
          target: command,
          decision: "deny",
        });
        return {
          content: [
            {
              type: "text",
              text: `[ctxguard circuit-breaker] ${breaker.reason ?? "Runaway failure loop detected"}`,
            },
          ],
          isError: true,
        };
      }

      const cap = max_tokens ?? engine.policy.default_max_tokens ?? 2000;
      const timeout = timeout_ms ?? 30000;

      const execResult = await new Promise<{ code: number; stdout: string; stderr: string }>(
        (resolve) => {
          const child = spawn(command, {
            cwd: workspaceDir,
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

      const combined = [execResult.stdout, execResult.stderr].filter(Boolean).join("\n");
      const compacted = await engine.compactLog(
        combined,
        cap,
        `mcp:exec:${command}`,
        undefined,
        sid,
      );
      const outcomeCheck = engine.circuit.recordCommandOutcome(
        sid,
        command,
        execResult.code,
        compacted.output,
        compacted.kept_tokens,
        engine.policy.max_identical_failures,
        engine.policy.max_session_tokens,
      );
      engine.recordAudit({
        session_id: sid,
        action: "mcp:exec",
        target: command,
        decision: "allow",
        redactions_count: compacted.redactions_count ?? 0,
        raw_tokens: compacted.raw_tokens,
        kept_tokens: compacted.kept_tokens,
      });
      const escalationNote = outcomeCheck.tripped
        ? `\n[ctxguard circuit-breaker warning] ${outcomeCheck.reason}`
        : "";
      const text = `exit_code=${execResult.code}\n${compacted.output}${escalationNote}\n\n[ctxguard mode=${compacted.mode} raw=${compacted.raw_tokens} kept=${compacted.kept_tokens} saved=${compacted.saved_tokens} (${compacted.reduction_pct}%) redacted=${compacted.redactions_count ?? 0}]`;

      return {
        content: [{ type: "text", text }],
        isError: execResult.code !== 0,
      };
    },
  );

  server.tool(
    "ctx_compact_log",
    "Strip ANSI codes, passing test chatter, and collapse duplicate log lines within a strict token budget.",
    {
      log: z.string().describe("Raw terminal or CI log output"),
      max_tokens: z.number().int().positive().optional().describe("Maximum token budget"),
    },
    async ({ log, max_tokens }) => {
      const res = await engine.compactLog(log, max_tokens, "mcp:compact_log");
      return {
        content: [{ type: "text", text: res.output }],
      };
    },
  );

  server.tool(
    "ctx_fold_json",
    "Structurally fold huge JSON payloads while retaining schema keys and summary counts.",
    {
      json: z.string().describe("Raw JSON payload"),
      max_tokens: z.number().int().positive().optional().describe("Maximum token budget"),
    },
    async ({ json, max_tokens }) => {
      const res = await engine.foldJson(json, max_tokens, "mcp:fold_json");
      return {
        content: [{ type: "text", text: res.output }],
      };
    },
  );

  server.tool(
    "ctx_stats",
    "Return cumulative token savings, reduction percentage, estimated USD saved, redactions, and session cache hits.",
    {},
    async () => {
      const summary = engine.metrics.summarize(15);
      return {
        content: [{ type: "text", text: JSON.stringify(summary, null, 2) }],
      };
    },
  );

  server.tool(
    "ctx_verify_audit",
    "Verify cryptographic HMAC-SHA256 hash-chain integrity of .ctxguard/audit.jsonl.",
    {},
    async () => {
      const verification = engine.audit.verify();
      return {
        content: [{ type: "text", text: JSON.stringify(verification, null, 2) }],
        isError: !verification.valid,
      };
    },
  );

  return {
    server,
    engine,
    start: async () => {
      const transport = new StdioServerTransport();
      await server.connect(transport);
    },
    stop: async () => {
      engine.close();
      await server.close();
    },
  };
}
