#!/usr/bin/env node
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { CtxGuardEngine } from "./core/engine.js";
import { installIntegrations, processClaudeHook } from "./hooks/claude.js";
import { createCtxGuardMcpServer } from "./mcp/server.js";

const VERSION = "0.1.0";

const HELP_TEXT = `
⚡ ctxguard — Context Optimization Gateway for Coding Agents
Version: ${VERSION}

USAGE:
  ctxguard <command> [options]

COMMANDS:
  wrap [opts] -- <cmd...>   Run a shell command with ANSI/test-noise stripping, dedup & token cap
  read <file> [opts]        Output AST skeleton, targeted line span, or SHA-256 session diff
  compact [opts]            Read stdin and emit noise-stripped, deduplicated, budgeted output
  mcp                       Start stdio MCP Context Proxy server (ctx_read_file, ctx_exec, ...)
  hook                      Process Claude Code PreToolUse/PostToolUse hook JSON from stdin
  init [opts]               Install Claude Code settings.json hooks, .mcp.json, and SKILL.md
  stats                     Show cumulative token savings & cache-hit analytics

OPTIONS:
  --max-tokens <n>          Maximum output token budget
  --session <id>            Session identifier for SHA-256 diff cache (default: default)
  --start <line>            1-based start line for 'read'
  --end <line>              1-based end line for 'read'
  --full                    Bypass AST skeleton on first read
  --mode <auto|log|json|code> Compaction mode for 'compact' (default: auto)
  --claude-global           Install hook into ~/.claude/settings.json during 'init'
  --json                    Machine-readable JSON output
  --stats                   Print savings metrics summary to stderr after wrap/read
  -h, --help                Show help
  -v, --version             Show version
`;

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return undefined;
}

function getNumFlag(args: string[], flag: string): number | undefined {
  const raw = getFlagValue(args, flag);
  if (!raw) return undefined;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : undefined;
}

async function readAllStdin(): Promise<string> {
  return new Promise((resolve) => {
    let data = "";
    process.stdin.setEncoding("utf-8");
    process.stdin.on("data", (chunk) => {
      data += chunk;
    });
    process.stdin.on("end", () => resolve(data));
  });
}

async function runWrapCommand(args: string[], engine: CtxGuardEngine): Promise<number> {
  const sepIdx = args.indexOf("--");
  const flagSlice = sepIdx >= 0 ? args.slice(0, sepIdx) : [];
  const cmdArgs = sepIdx >= 0 ? args.slice(sepIdx + 1) : args;

  const maxTokens = getNumFlag(flagSlice, "--max-tokens") ?? 2000;
  const showStats = flagSlice.includes("--stats");

  if (cmdArgs.length === 0) {
    console.error("Usage: ctxguard wrap [--max-tokens N] -- <command...>");
    return 1;
  }

  const fullCmd = cmdArgs.join(" ");
  const result = await new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
    const child = spawn(fullCmd, {
      cwd: process.cwd(),
      shell: true,
      stdio: ["inherit", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => {
      stdout += d.toString();
    });
    child.stderr.on("data", (d) => {
      stderr += d.toString();
    });
    child.on("close", (code) => resolve({ code: code ?? 1, stdout, stderr }));
  });

  const combined = [result.stdout, result.stderr].filter(Boolean).join("\n");
  const optimized = await engine.compactLog(combined, maxTokens, `wrap:${cmdArgs[0]}`);
  if (optimized.output.length > 0) {
    process.stdout.write(`${optimized.output}\n`);
  }
  if (showStats) {
    process.stderr.write(
      `[ctxguard] backend=${optimized.backend} mode=${optimized.mode} raw=${optimized.raw_tokens} kept=${optimized.kept_tokens} saved=${optimized.saved_tokens} (${optimized.reduction_pct}%)\n`,
    );
  }
  return result.code;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === "-h" || cmd === "--help") {
    console.log(HELP_TEXT.trim());
    return;
  }
  if (cmd === "-v" || cmd === "--version") {
    console.log(VERSION);
    return;
  }

  const engine = new CtxGuardEngine(process.cwd());
  try {
    switch (cmd) {
      case "wrap": {
        const code = await runWrapCommand(args.slice(1), engine);
        engine.close();
        process.exit(code);
        return;
      }
      case "read": {
        const filePath = args[1];
        if (!filePath || filePath.startsWith("-")) {
          console.error("Usage: ctxguard read <file> [--start N --end M --max-tokens N --full]");
          process.exit(1);
        }
        const absPath = path.resolve(process.cwd(), filePath);
        const content = fs.readFileSync(absPath, "utf-8");
        const res = await engine.readFile(
          filePath,
          content,
          {
            sessionId: getFlagValue(args, "--session") ?? "cli",
            startLine: getNumFlag(args, "--start"),
            endLine: getNumFlag(args, "--end"),
            maxTokens: getNumFlag(args, "--max-tokens"),
            full: args.includes("--full"),
          },
          `read:${filePath}`,
        );
        if (args.includes("--json")) {
          console.log(JSON.stringify(res, null, 2));
        } else {
          console.log(res.output);
          if (args.includes("--stats")) {
            console.error(
              `[ctxguard] mode=${res.mode} raw=${res.raw_tokens} kept=${res.kept_tokens} saved=${res.saved_tokens} (${res.reduction_pct}%)`,
            );
          }
        }
        break;
      }
      case "compact": {
        const raw = await readAllStdin();
        const modeRaw = (getFlagValue(args, "--mode") ?? "auto") as
          | "auto"
          | "log"
          | "json"
          | "code";
        const res = await engine.compactAuto(raw, {
          mode: modeRaw,
          maxTokens: getNumFlag(args, "--max-tokens"),
        });
        if (args.includes("--json")) {
          console.log(JSON.stringify(res, null, 2));
        } else {
          console.log(res.output);
        }
        break;
      }
      case "mcp": {
        engine.close();
        const mcp = createCtxGuardMcpServer(process.cwd());
        await mcp.start();
        return;
      }
      case "hook": {
        const raw = await readAllStdin();
        if (raw.trim()) {
          const payload = JSON.parse(raw);
          const result = await processClaudeHook(payload, engine);
          if (Object.keys(result).length > 0) {
            console.log(JSON.stringify(result));
          }
        }
        break;
      }
      case "init": {
        const useGlobal = args.includes("--claude-global");
        const created = installIntegrations(process.cwd(), {
          claudeGlobal: useGlobal,
          claudeLocal: !useGlobal,
          mcpConfig: true,
          skill: true,
        });
        if (args.includes("--json")) {
          console.log(JSON.stringify({ installed: created }, null, 2));
        } else {
          console.log("⚡ Initialized ctxguard integrations:");
          for (const f of created) {
            console.log(`  • ${f}`);
          }
        }
        break;
      }
      case "stats": {
        const summary = engine.metrics.summarize(10);
        if (args.includes("--json")) {
          console.log(JSON.stringify(summary, null, 2));
        } else {
          console.log(
            `ctxguard stats: events=${summary.total_events} raw=${summary.total_raw_tokens} kept=${summary.total_kept_tokens} saved=${summary.total_saved_tokens} (${summary.overall_reduction_pct}% saved) cache_hits=${summary.cache_hits}`,
          );
        }
        break;
      }
      default:
        console.error(`Unknown command '${cmd}'. Run 'ctxguard --help' for usage.`);
        process.exit(1);
    }
  } finally {
    if (cmd !== "mcp") {
      engine.close();
    }
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
