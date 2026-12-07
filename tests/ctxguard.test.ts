import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { CtxGuardEngine } from "../src/core/engine.js";
import {
  installIntegrations,
  processClaudeHook,
  shouldWrapBashCommand,
} from "../src/hooks/claude.js";

describe("ContextGuard Phase 1 Core Optimization & Integrations", () => {
  let tmpDir: string;
  let engine: CtxGuardEngine;

  before(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ctxguard-test-"));
    engine = new CtxGuardEngine(tmpDir, true);
  });

  after(() => {
    engine.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("strips ANSI codes, passing noise, and deduplicates repetitive logs with >70% reduction", async () => {
    const lines: string[] = [];
    for (let i = 1; i <= 90; i += 1) {
      lines.push(`\u001b[32m✔ test case #${i} passed (1.4ms)\u001b[0m`);
    }
    for (let i = 1; i <= 30; i += 1) {
      lines.push(
        `2026-12-07T10:00:${String(i % 60).padStart(2, "0")}Z INFO polling queue id=11111111-1111-1111-1111-111111111111`,
      );
    }
    lines.push("\u001b[31mERROR: Assertion failed at src/auth.ts:42\u001b[0m");

    const raw = lines.join("\n");
    const res = await engine.compactLog(raw, 500, "test:log");

    assert.equal(res.output.includes("ERROR: Assertion failed at src/auth.ts:42"), true);
    assert.equal(res.output.includes("[x30 repeated]"), true);
    assert.equal(res.output.includes("\u001b["), false);
    assert.equal(
      res.reduction_pct >= 70,
      true,
      `Expected >=70% reduction, got ${res.reduction_pct}%`,
    );
  });

  it("folds deep JSON arrays and objects cleanly", async () => {
    const items = Array.from({ length: 40 }, (_, i) => ({
      id: i,
      payload: { level2: { level3: { level4: { detail: `row-${i}` } } } },
    }));
    const raw = JSON.stringify({ status: "ok", items });
    const res = await engine.foldJson(raw);

    assert.equal(res.mode, "json_fold");
    assert.equal(res.output.includes('"status": "ok"'), true);
    assert.equal(res.output.includes("36 more items folded"), true);
    assert.equal(res.kept_tokens < res.raw_tokens, true);
  });

  it("generates AST skeletons for large code files, serves spans, and tracks SHA-256 session diff cache", async () => {
    const bodyLines = Array.from({ length: 12 }, (_, idx) => `  const v${idx} = ${idx};`).join(
      "\n",
    );
    const longFile = [
      'import fs from "node:fs";',
      "export interface Opts { strict: boolean; }",
      "export function alpha(opts: Opts): number {",
      bodyLines,
      "  return v0;",
      "}",
      "export function beta(x: number): number {",
      bodyLines,
      "  return x + v1;",
      "}",
      ...Array.from({ length: 40 }, (_, idx) => `export const CONST_${idx} = ${idx};`),
    ].join("\n");

    const filePath = "src/sample.ts";
    const first = await engine.readFile(filePath, longFile, { sessionId: "s1" });
    assert.equal(first.mode, "ast_skeleton");
    assert.equal(first.output.includes("export function alpha(opts: Opts): number"), true);
    assert.equal(first.output.includes("/* ... L"), true);
    assert.equal(first.output.includes("const v5 = 5;"), false);

    // Second identical read -> SHA-256 unchanged stub
    const second = await engine.readFile(filePath, longFile, { sessionId: "s1" });
    assert.equal(second.mode, "diff_unchanged");
    assert.equal(second.cache_hit, true);
    assert.equal(second.output.includes("unchanged since turn 1"), true);

    // Modified read -> line delta hunks
    const modified = longFile.replace(
      "export const CONST_20 = 20;",
      "export const CONST_20 = 999;",
    );
    const third = await engine.readFile(filePath, modified, { sessionId: "s1" });
    assert.equal(third.mode, "diff_delta");
    assert.equal(third.cache_hit, true);
    assert.equal(third.output.includes("-export const CONST_20 = 20;"), true);
    assert.equal(third.output.includes("+export const CONST_20 = 999;"), true);

    // Explicit line span bypasses folding
    const span = await engine.readFile(filePath, longFile, { startLine: 3, endLine: 7 });
    assert.equal(span.mode, "span");
    assert.equal(span.output.includes("   3 | export function alpha"), true);
  });

  it("rewrites noisy Bash commands in Claude PreToolUse hook and compacts large PostToolUse output", async () => {
    assert.equal(shouldWrapBashCommand("npm test"), true);
    assert.equal(shouldWrapBashCommand("ctxguard wrap -- npm test"), false);
    assert.equal(shouldWrapBashCommand("echo ok && ls"), false);

    const pre = await processClaudeHook(
      {
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command: "pnpm test" },
      },
      engine,
    );
    assert.equal(
      pre.hookSpecificOutput?.updatedInput?.command,
      "ctxguard wrap --max-tokens 2000 -- pnpm test",
    );

    const hugeOutput = `${Array.from({ length: 120 }, (_, i) => `✔ pass ${i}`).join("\n")}\nERROR: boom`;
    const post = await processClaudeHook(
      {
        hook_event_name: "PostToolUse",
        tool_name: "Bash",
        tool_response: hugeOutput,
      },
      engine,
    );
    assert.equal(post.hookSpecificOutput?.additionalContext?.includes("ERROR: boom"), true);
  });

  it("installs Claude settings.json hooks, .mcp.json, and SKILL.md non-destructively", () => {
    fs.writeFileSync(
      path.join(tmpDir, ".mcp.json"),
      JSON.stringify({ mcpServers: { existing: { command: "echo" } } }, null, 2),
      "utf-8",
    );

    const created = installIntegrations(tmpDir, {
      claudeLocal: true,
      mcpConfig: true,
      skill: true,
    });
    assert.equal(created.length, 3);

    const claudeCfg = JSON.parse(
      fs.readFileSync(path.join(tmpDir, ".claude", "settings.json"), "utf-8"),
    );
    assert.equal(JSON.stringify(claudeCfg.hooks).includes("ctxguard hook"), true);

    const mcpCfg = JSON.parse(fs.readFileSync(path.join(tmpDir, ".mcp.json"), "utf-8"));
    assert.ok(mcpCfg.mcpServers.existing);
    assert.ok(mcpCfg.mcpServers.ctxguard);

    assert.equal(fs.existsSync(path.join(tmpDir, "SKILL.md")), true);

    const summary = engine.metrics.summarize(10);
    assert.equal(summary.total_events > 0, true);
    assert.equal(summary.total_saved_tokens > 0, true);
  });

  it("serves valid MCP initialize & tools/list JSON-RPC responses over stdio", async () => {
    await new Promise<void>((resolve, reject) => {
      const child = spawn(process.execPath, [path.resolve("dist/cli.js"), "mcp"], {
        cwd: process.cwd(),
        stdio: ["pipe", "pipe", "pipe"],
      });

      let out = "";
      let err = "";
      const timer = setTimeout(() => {
        child.kill();
        reject(new Error(`MCP stdio timeout. stdout=${out} stderr=${err}`));
      }, 6000);

      child.stdout.on("data", (d) => {
        out += d.toString();
        if (out.includes('"id":2') && out.includes("ctx_read_file")) {
          clearTimeout(timer);
          child.kill();
          resolve();
        }
      });
      child.stderr.on("data", (d) => {
        err += d.toString();
      });

      child.stdin.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2024-11-05",
            capabilities: {},
            clientInfo: { name: "ctxguard-test", version: "0.1.0" },
          },
        })}\n`,
      );
      child.stdin.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })}\n`,
      );
    });
  });
});
