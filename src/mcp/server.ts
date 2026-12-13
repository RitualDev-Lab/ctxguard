import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { CheckpointManager } from "../core/checkpoint.js";
import { CtxGuardEngine } from "../core/engine.js";
import { createHandoffCapsule, formatHandoffMarkdown } from "../handoff/capsule.js";
import { PersistentSemanticIndex, type PrefetchCandidate } from "../index/semantic-index.js";
import { resolveContainedRealPath } from "../security/policy.js";
import { CTXGUARD_VERSION } from "../version.js";
import { regexReplaceAstScoped, renameSymbolAcrossWorkspace } from "./refactor.js";
import { McpMetaRouter } from "./router.js";

function resolveSafePath(workspaceDir: string, targetPath: string): string {
  return resolveContainedRealPath(workspaceDir, targetPath);
}

export function createCtxGuardMcpServer(
  workspaceDir = process.cwd(),
  customRouter?: McpMetaRouter,
): {
  server: McpServer;
  engine: CtxGuardEngine;
  semanticIndex: PersistentSemanticIndex;
  router: McpMetaRouter;
  start: () => Promise<void>;
  stop: () => Promise<void>;
} {
  const engine = new CtxGuardEngine(workspaceDir);
  const semanticIndex = new PersistentSemanticIndex(workspaceDir);
  const checkpoints = new CheckpointManager(workspaceDir);
  const router = customRouter ?? new McpMetaRouter(engine);
  if (!customRouter) {
    router.loadFromMcpJson(workspaceDir);
  }
  const server = new McpServer({
    name: "ctxguard-mcp",
    version: CTXGUARD_VERSION,
  });

  async function buildSpeculativePrefetchSection(
    candidates: PrefetchCandidate[],
    sessionId: string,
    perFileBudget = 450,
  ): Promise<string> {
    if (candidates.length === 0) return "";
    const parts: string[] = [];
    for (const cand of candidates) {
      if (!engine.checkPathPolicy(cand.file).allowed) continue;
      const abs = resolveSafePath(workspaceDir, cand.file);
      if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
      const raw = fs.readFileSync(abs, "utf-8");
      const digest = await engine.readFile(
        cand.file,
        raw,
        { sessionId, maxTokens: perFileBudget },
        `mcp:prefetch:${cand.file}`,
      );
      if (digest.output.trim().length > 0) {
        parts.push(`--- ${cand.file} (${cand.reason}) [${digest.mode}] ---\n${digest.output}`);
      }
    }
    return parts.length > 0
      ? `\n\n[ctxguard speculative prefetch (${parts.length} related skeletons)]\n${parts.join("\n\n")}`
      : "";
  }

  server.tool(
    "ctx_read_file",
    "Read a source/config file with Tree-sitter AST skeletons, SHA-256 session diff caching, and token budgeting to prevent cache-read bloat.",
    {
      path: z.string().describe("File path relative to workspace root"),
      session_id: z.string().optional().describe("Session identifier for diff caching"),
      max_tokens: z.number().int().positive().optional().describe("Optional max token cap"),
      full: z.boolean().optional().describe("Return full raw content instead of AST skeleton"),
      prefetch: z
        .boolean()
        .optional()
        .describe("Speculatively bundle top 2 related caller/dependency skeletons (default: true)"),
    },
    async ({ path: reqPath, session_id, max_tokens, full, prefetch }) => {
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
      let prefetchBlock = "";
      if ((prefetch ?? true) && !full && res.mode === "ast_skeleton") {
        const candidates = await semanticIndex.predictRelatedFiles(reqPath, 2);
        prefetchBlock = await buildSpeculativePrefetchSection(candidates, session_id ?? "mcp", 450);
      }
      return {
        content: [
          {
            type: "text",
            text: `${res.output}${prefetchBlock}\n\n[ctxguard mode=${res.mode} raw=${res.raw_tokens} kept=${res.kept_tokens} saved=${res.saved_tokens} (${res.reduction_pct}%) redacted=${res.redactions_count ?? 0}]`,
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
      cow: z
        .boolean()
        .optional()
        .describe("Run inside isolated Copy-on-Write sandbox overlay before mutating workspace"),
      apply_on_success: z
        .boolean()
        .optional()
        .describe("Apply CoW sandbox file edits back to workspace only if exit_code === 0"),
      allow_network: z
        .boolean()
        .optional()
        .describe("Allow outbound network access inside CoW sandbox (default: policy false)"),
    },
    async ({
      command,
      session_id,
      max_tokens,
      timeout_ms,
      cow,
      apply_on_success,
      allow_network,
    }) => {
      const sid = session_id ?? "mcp";
      if (cow) {
        const res = await engine.runInCowSandbox(command, {
          sessionId: sid,
          maxTokens: max_tokens,
          timeoutMs: timeout_ms,
          applyOnSuccess: apply_on_success,
          allowNetwork: allow_network,
        });
        const patchNote = res.patchset ? `\n\n[CoW patchset]\n${res.patchset}` : "";
        return {
          content: [
            {
              type: "text",
              text: `exit_code=${res.exit_code} (CoW sandbox_id=${res.sandbox_id}, network_isolated=${res.network_isolated}, patch_applied=${res.patch_applied})\n${res.compacted_output}${patchNote}`,
            },
          ],
          isError: !res.passed,
        };
      }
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
      // Inject rehydrated secrets strictly via child environment variables instead of shell string interpolation.
      const preparedExec = engine.vault.prepareShellExec(command, sid, process.env);

      const execResult = await new Promise<{ code: number; stdout: string; stderr: string }>(
        (resolve) => {
          const child = spawn(preparedExec.command, {
            cwd: workspaceDir,
            env: preparedExec.env,
            shell: true,
            stdio: ["ignore", "pipe", "pipe"],
          });
          let stdout = "";
          let stderr = "";
          const timer = setTimeout(() => {
            if (!child.killed) child.kill();
          }, timeout);

          child.stdout.on("data", (d) => {
            stdout += d.toString();
          });
          child.stderr.on("data", (d) => {
            stderr += d.toString();
          });
          child.on("error", (err) => {
            clearTimeout(timer);
            resolve({ code: 1, stdout, stderr: `${stderr}\n${err.message}`.trim() });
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
      let failureAssist = "";
      if (execResult.code !== 0) {
        const traceHits = await semanticIndex.predictRelatedFilesForTrace(combined, 2);
        failureAssist += await buildSpeculativePrefetchSection(traceHits, sid, 400);
        const ckptDiff = checkpoints.diff();
        if (ckptDiff?.has_changes) {
          failureAssist += `\n\n${ckptDiff.summary_markdown}\nRollback hint: invoke ctx_checkpoint(action="rollback") to revert trial edits.`;
        }
      }
      const text = `exit_code=${execResult.code}\n${compacted.output}${escalationNote}${failureAssist}\n\n[ctxguard mode=${compacted.mode} raw=${compacted.raw_tokens} kept=${compacted.kept_tokens} saved=${compacted.saved_tokens} (${compacted.reduction_pct}%) redacted=${compacted.redactions_count ?? 0}]`;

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

  server.tool(
    "ctx_symbol",
    "Look up symbol definitions, signatures, and line ranges from the persistent commit-keyed Semantic Repo Index.",
    {
      query: z.string().describe("Symbol name or substring to find"),
    },
    async ({ query }) => {
      const matches = await semanticIndex.findSymbol(query);
      return {
        content: [{ type: "text", text: JSON.stringify(matches.slice(0, 20), null, 2) }],
      };
    },
  );

  server.tool(
    "ctx_callers",
    "Find cross-file callers of a symbol using the Tree-sitter call-graph index without running multi-file grep.",
    {
      symbol: z.string().describe("Exact symbol/function name"),
    },
    async ({ symbol }) => {
      const callers = await semanticIndex.findCallers(symbol);
      return {
        content: [{ type: "text", text: JSON.stringify(callers.slice(0, 30), null, 2) }],
      };
    },
  );

  server.tool(
    "ctx_impact",
    "Compute 2-hop transitive caller impact graph and affected files for a symbol.",
    {
      symbol: z.string().describe("Target symbol to analyze"),
      hops: z
        .number()
        .int()
        .positive()
        .max(4)
        .optional()
        .describe("Transitive hop depth (default 2)"),
    },
    async ({ symbol, hops }) => {
      const report = await semanticIndex.analyzeImpact(symbol, hops ?? 2);
      return {
        content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
      };
    },
  );

  server.tool(
    "ctx_create_handoff",
    "Generate a compact HMAC-signed Sub-Agent Context Handoff Capsule (modified AST diffs, touched symbols & redacted failures).",
    {
      goal: z.string().optional().describe("Sub-agent goal description"),
      session_id: z.string().optional().describe("Session identifier"),
      max_tokens: z
        .number()
        .int()
        .positive()
        .optional()
        .describe("Max capsule token budget (default 1200)"),
    },
    async ({ goal, session_id, max_tokens }) => {
      const capsule = await createHandoffCapsule(workspaceDir, engine, {
        goal,
        sessionId: session_id ?? "mcp",
        maxTokens: max_tokens,
      });
      return {
        content: [
          { type: "text", text: `${formatHandoffMarkdown(capsule)}\n\n${JSON.stringify(capsule)}` },
        ],
      };
    },
  );

  server.tool(
    "ctx_find_tool",
    "Meta-Tool Lazy Schema Router: discover downstream MCP tools by intent without loading bloated JSON schemas.",
    {
      intent: z.string().describe("Natural-language intent or keyword"),
      limit: z.number().int().positive().max(20).optional().describe("Max matching tools"),
    },
    async ({ intent, limit }) => {
      const matches = router.findTools(intent, limit ?? 5);
      return {
        content: [{ type: "text", text: JSON.stringify(matches, null, 2) }],
      };
    },
  );

  server.tool(
    "ctx_invoke_tool",
    "Meta-Tool Lazy Schema Router: invoke a downstream MCP tool through policy, secret redaction & output compaction.",
    {
      server: z.string().describe("Target downstream MCP server name"),
      tool: z.string().describe("Tool name on downstream server"),
      args: z.record(z.string(), z.unknown()).optional().describe("Tool arguments object"),
      session_id: z.string().optional().describe("Session ID"),
      max_tokens: z.number().int().positive().optional().describe("Max compacted output tokens"),
    },
    async ({ server: srvName, tool, args, session_id, max_tokens }) => {
      const res = await router.invokeTool({
        server: srvName,
        tool,
        args,
        sessionId: session_id ?? "mcp",
        maxTokens: max_tokens,
      });
      return {
        content: [{ type: "text", text: res.output }],
        isError: !res.ok,
      };
    },
  );

  server.tool(
    "ctx_rename_symbol",
    "Deterministic AST-scoped symbol rename across workspace files (skips comments and string literals).",
    {
      old_name: z.string().describe("Existing symbol identifier to rename"),
      new_name: z.string().describe("Replacement symbol identifier"),
      files: z
        .array(z.string())
        .optional()
        .describe("Optional explicit subset of relative file paths"),
      include_strings: z
        .boolean()
        .optional()
        .describe("Also rename inside string literals (default: false)"),
      dry_run: z.boolean().optional().describe("Preview changes without writing files"),
    },
    async ({ old_name, new_name, files, include_strings, dry_run }) => {
      const res = renameSymbolAcrossWorkspace(workspaceDir, engine, {
        oldName: old_name,
        newName: new_name,
        files,
        includeStrings: include_strings,
        dryRun: dry_run,
      });
      return {
        content: [{ type: "text", text: JSON.stringify(res, null, 2) }],
      };
    },
  );

  server.tool(
    "ctx_regex_replace_ast",
    "Deterministic regex search-and-replace scoped strictly to code tokens (skips comments and strings by default).",
    {
      pattern: z.string().describe("Regular expression pattern"),
      replacement: z.string().describe("Replacement string (supports $1, $& backreferences)"),
      flags: z.string().optional().describe("Optional regex flags (default: g)"),
      files: z
        .array(z.string())
        .optional()
        .describe("Optional explicit subset of relative file paths"),
      include_strings: z
        .boolean()
        .optional()
        .describe("Also transform string literals (default: false)"),
      dry_run: z.boolean().optional().describe("Preview changes without writing files"),
    },
    async ({ pattern, replacement, flags, files, include_strings, dry_run }) => {
      const res = regexReplaceAstScoped(workspaceDir, engine, {
        pattern,
        replacement,
        flags,
        files,
        includeStrings: include_strings,
        dryRun: dry_run,
      });
      return {
        content: [{ type: "text", text: JSON.stringify(res, null, 2) }],
      };
    },
  );

  server.tool(
    "ctx_dependency_path",
    "Find shortest import/call chain between two symbols or source files using the Semantic Repo Index.",
    {
      from: z.string().describe("Origin symbol name or file path"),
      to: z.string().describe("Target symbol name or file path"),
    },
    async ({ from, to }) => {
      const res = await semanticIndex.findDependencyPath(from, to);
      return {
        content: [{ type: "text", text: JSON.stringify(res, null, 2) }],
      };
    },
  );

  server.tool(
    "ctx_checkpoint",
    "Plan-and-Verify git/workspace checkpoints: snapshot before multi-file edits, inspect semantic diffs, list checkpoints, or rollback cleanly.",
    {
      action: z.enum(["create", "diff", "rollback", "list"]).describe("Checkpoint operation"),
      label: z.string().optional().describe("Human-readable label when creating a checkpoint"),
      checkpoint_id: z.string().optional().describe("Specific checkpoint ID (defaults to latest)"),
      session_id: z.string().optional().describe("Session identifier"),
    },
    async ({ action, label, checkpoint_id, session_id }) => {
      if (action === "create") {
        const meta = checkpoints.create(label ?? "mcp-checkpoint", session_id ?? "mcp");
        return { content: [{ type: "text", text: JSON.stringify(meta, null, 2) }] };
      }
      if (action === "list") {
        return { content: [{ type: "text", text: JSON.stringify(checkpoints.list(), null, 2) }] };
      }
      if (action === "diff") {
        const d = checkpoints.diff(checkpoint_id);
        return {
          content: [
            {
              type: "text",
              text: d
                ? `${d.summary_markdown}\n\n${JSON.stringify(d, null, 2)}`
                : "No checkpoints recorded.",
            },
          ],
        };
      }
      const res = checkpoints.rollback(checkpoint_id);
      return { content: [{ type: "text", text: JSON.stringify(res, null, 2) }] };
    },
  );

  server.tool(
    "ctx_sandbox_exec",
    "Execute risky shell/test commands inside an ephemeral Copy-on-Write filesystem & network sandbox before mutating the developer tree; returns distilled pass/fail + compact patchset.",
    {
      command: z.string().describe("Shell command to run inside CoW overlay"),
      session_id: z.string().optional().describe("Session identifier"),
      allow_network: z.boolean().optional().describe("Permit outbound network (default false)"),
      apply_on_success: z
        .boolean()
        .optional()
        .describe("Copy CoW edits back to workspace when exit_code === 0"),
      max_tokens: z.number().int().positive().optional().describe("Max compacted output tokens"),
    },
    async ({ command, session_id, allow_network, apply_on_success, max_tokens }) => {
      const res = await engine.runInCowSandbox(command, {
        sessionId: session_id ?? "mcp",
        allowNetwork: allow_network,
        applyOnSuccess: apply_on_success,
        maxTokens: max_tokens,
      });
      return {
        content: [{ type: "text", text: JSON.stringify(res, null, 2) }],
        isError: !res.passed,
      };
    },
  );

  return {
    server,
    engine,
    semanticIndex,
    router,
    start: async () => {
      const transport = new StdioServerTransport();
      await server.connect(transport);
    },
    stop: async () => {
      await router.close();
      engine.close();
      await server.close();
    },
  };
}
