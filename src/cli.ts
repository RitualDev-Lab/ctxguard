#!/usr/bin/env node
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { evaluateCiGate } from "./action/gate.js";
import {
  buildSampleSessionTurns,
  distillGoldenTrajectory,
  exportShareArtifacts,
  formatBenchmarkReport,
  parseJsonlSession,
  runReplayBenchmark,
  verifySignedBenchmarkCard,
} from "./bench/runner.js";
import type { SignedBenchmarkCard } from "./bench/share-badge.js";
import { CheckpointManager } from "./core/checkpoint.js";
import { CtxGuardEngine } from "./core/engine.js";
import { formatDoctorReport, runDoctor } from "./doctor/checks.js";
import {
  type HandoffCapsule,
  createHandoffCapsule,
  formatHandoffMarkdown,
  verifyHandoffCapsule,
} from "./handoff/capsule.js";
import { processClaudeHook } from "./hooks/claude.js";
import { PersistentSemanticIndex } from "./index/semantic-index.js";
import {
  type FleetClientId,
  discoverAndWireFleet,
  formatFleetReport,
} from "./integrations/fleet.js";
import { regexReplaceAstScoped, renameSymbolAcrossWorkspace } from "./mcp/refactor.js";
import { createCtxGuardMcpServer } from "./mcp/server.js";
import { startLlmProxy } from "./proxy/llm-proxy.js";
import type { FallbackProviderTarget, ProviderKind } from "./proxy/router.js";
import {
  type SignedPolicyBundle,
  applySignedPolicyBundle,
  fetchAndApplyPolicyBundle,
} from "./security/policy-bundle.js";
import { optimizePolicyFromLogs } from "./security/tuner.js";
import { distillPlaybookIntoSkillFile, generateSkillMarkdown } from "./skill/generator.js";
import { analyzeContextDebt, formatContextDebtReport } from "./telemetry/context-debt.js";
import {
  enrollControlPlane,
  shipContextDebtDigest,
  syncWithControlPlane,
} from "./telemetry/control-plane.js";
import { type SiemVendor, shipAuditToSiem } from "./telemetry/siem.js";

const VERSION = "0.1.0";

const HELP_TEXT = `
⚡ ctxguard — Enterprise Context Optimization & Prompt-Cache Gateway
Version: ${VERSION}

USAGE:
  ctxguard <command> [options]

COMMANDS:
  wrap [opts] -- <cmd...>   Run a shell command with noise stripping, dedup, token cap (or --cow sandbox)
  sandbox [opts] -- <cmd>   Run risky command inside isolated CoW overlay before mutating workspace
  read <file> [opts]        Output AST skeleton, targeted line span, or SHA-256 session diff
  compact [opts]            Read stdin and emit noise-stripped, deduplicated, budgeted output
  mcp                       Start stdio MCP Context Proxy server (ctx_read_file, ctx_exec, ...)
  proxy [opts]              Start zero-buffering SSE LLM Reverse Proxy + /dashboard + /metrics
  dashboard [opts]          Start standalone live web telemetry dashboard (/dashboard)
  bench [file.jsonl]        Replay session logs with vs. without ctxguard and prove USD/cache savings
  doctor [opts]             Diagnose Rust/Go native binaries, hooks, policy, audit & proxy health
  gate [opts]               Run CI log compactor + blob & ctxguard.toml policy gate
  index [opts]              Build/refresh commit-keyed Semantic Repo Index (or --export/--import bundle)
  symbol <name> [opts]      Query symbol definitions, callers (--callers), or impact (--impact)
  path <from> <to>          Trace shortest call/import chain between two symbols or files
  refactor <op> [opts]      Run deterministic AST-scoped 'rename <old> <new>' or 'regex <pat> <rep>'
  checkpoint <action>       Manage Plan-and-Verify snapshots (create | diff | rollback | list)
  handoff [opts]            Emit or --verify HMAC-signed Sub-Agent Context Handoff Capsule
  hook                      Process Claude Code PreToolUse/PostToolUse hook JSON from stdin
  skill [opts]              Generate repo-tailored SKILL.md (or --distill golden trajectories)
  debt [opts]               Surface Context Debt hotspots & anti-patterns from audit/metrics logs
  audit verify [--json]     Verify HMAC-SHA256 integrity of .ctxguard/audit.jsonl
  audit ship <v> <url>      Stream audit records to SIEM (datadog | splunk | loki)
  policy check <target>     Evaluate ctxguard.toml policy against path, command, or SQL (--type sql)
  policy optimize [--apply] Tune compression rules from audit/metrics logs
  policy sync <src>         Verify and apply signed remote ctxguard.toml policy bundle
  fabric status [--json]    Inspect unified ctxguard + AgentShield + DBShield policy/vault/audit contract
  login --org <org> [opts]  Enroll workspace into hosted Control Plane with SSO/SCIM identity mapping
  sync [opts]               Sync telemetry, pull signed org policy bundle & send Context Debt digest
  init [opts]               Auto-discover, wire & verify all 8 AI coding clients + SKILL.md & policy
  stats                     Show cumulative token savings, USD saved & cache-hit analytics

OPTIONS:
  --max-tokens <n>          Maximum output token budget
  --session <id>            Session identifier for SHA-256 diff cache (default: default)
  --turn <n>                Explicit turn depth for adaptive token budgeting
  --adaptive                Enable turn-depth adaptive token caps (4000 -> 800)
  --user <id>               User attribution ID for multi-user telemetry
  --start <line>            1-based start line for 'read'
  --end <line>              1-based end line for 'read'
  --full                    Bypass AST skeleton on first read
  --mode <auto|log|json|code|diff|diagnostics> Compaction mode for 'compact' (default: auto)
  --port <n>                HTTP port for proxy / dashboard (default: 4870)
  --host <addr>             HTTP bind host (default: 127.0.0.1)
  --upstream <url>          Upstream LLM API base URL (default: https://api.anthropic.com)
  --proxy <url>             Proxy URL for 'doctor' health ping (default: http://127.0.0.1:4870)
  --sample                  Run built-in multi-turn session fixture in 'bench'
  --type <path|command>     Target type for 'policy check' (default: path)
  --write                   Write generated SKILL.md to disk in 'skill' command
  --policy                  Write starter ctxguard.toml policy file during 'init'
  --claude-global           Install hook into ~/.claude/settings.json during 'init'
  --all                     Wire every supported client (Cursor, Windsurf, Cline/Roo, OpenCode, Copilot, Codex, Antigravity)
  --clients <list>          Comma-separated client IDs for 'init'
  --dry-run                 Preview fleet onboarding changes without writing files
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

  const localCmd = engine.vault.rehydrateForExec(fullCmd, sessionId).text;
  const result = await new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
    const child = spawn(localCmd, {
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
  const optimized = await engine.compactLog(
    combined,
    maxTokens,
    `wrap:${cmdArgs[0]}`,
    getFlagValue(flagSlice, "--user"),
    sessionId,
    turn,
    adaptive,
  );
  engine.circuit.recordCommandOutcome(
    sessionId,
    fullCmd,
    result.code,
    optimized.output,
    optimized.kept_tokens,
    engine.policy.max_identical_failures,
    engine.policy.max_session_tokens,
  );
  engine.recordAudit({
    actor: getFlagValue(flagSlice, "--user"),
    session_id: sessionId,
    action: "cli:wrap",
    target: fullCmd,
    decision: "allow",
    redactions_count: optimized.redactions_count ?? 0,
    raw_tokens: optimized.raw_tokens,
    kept_tokens: optimized.kept_tokens,
  });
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
      case "sandbox": {
        const sepIdx = args.indexOf("--");
        const flagSlice = sepIdx >= 0 ? args.slice(1, sepIdx) : args.slice(1);
        const cmdArgs = sepIdx >= 0 ? args.slice(sepIdx + 1) : [];
        if (cmdArgs.length === 0) {
          console.error("Usage: ctxguard sandbox [--apply] [--allow-network] -- <command...>");
          process.exit(1);
        }
        const res = await engine.runInCowSandbox(cmdArgs.join(" "), {
          sessionId: getFlagValue(flagSlice, "--session") ?? "cli-sandbox",
          maxTokens: getNumFlag(flagSlice, "--max-tokens"),
          allowNetwork: flagSlice.includes("--allow-network"),
          applyOnSuccess: flagSlice.includes("--apply"),
        });
        console.log(JSON.stringify(res, null, 2));
        if (!res.passed) process.exit(res.exit_code || 1);
        break;
      }
      case "read": {
        const filePath = args[1];
        if (!filePath || filePath.startsWith("-")) {
          console.error("Usage: ctxguard read <file> [--start N --end M --max-tokens N --full]");
          process.exit(1);
        }
        const pathDecision = engine.checkPathPolicy(filePath);
        if (!pathDecision.allowed) {
          engine.recordAudit({ action: "cli:read", target: filePath, decision: "deny" });
          console.error(`[ctxguard policy denied] ${pathDecision.reason ?? filePath}`);
          process.exit(1);
        }
        const absPath = path.resolve(process.cwd(), filePath);
        const content = fs.readFileSync(absPath, "utf-8");
        const res = await engine.readFile(
          filePath,
          content,
          {
            sessionId: getFlagValue(args, "--session") ?? "cli",
            userId: getFlagValue(args, "--user"),
            startLine: getNumFlag(args, "--start"),
            endLine: getNumFlag(args, "--end"),
            maxTokens: getNumFlag(args, "--max-tokens"),
            full: args.includes("--full"),
            turn: getNumFlag(args, "--turn"),
            adaptiveBudget: args.includes("--adaptive"),
          },
          `read:${filePath}`,
        );
        engine.recordAudit({
          actor: getFlagValue(args, "--user"),
          session_id: getFlagValue(args, "--session") ?? "cli",
          action: "cli:read",
          target: filePath,
          decision: "allow",
          redactions_count: res.redactions_count ?? 0,
          raw_tokens: res.raw_tokens,
          kept_tokens: res.kept_tokens,
        });
        if (args.includes("--json")) {
          console.log(JSON.stringify(res, null, 2));
        } else {
          console.log(res.output);
          if (args.includes("--stats")) {
            console.error(
              `[ctxguard] mode=${res.mode} raw=${res.raw_tokens} kept=${res.kept_tokens} saved=${res.saved_tokens} (${res.reduction_pct}%) redacted=${res.redactions_count ?? 0}`,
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
          | "code"
          | "diff"
          | "diagnostics";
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
      case "proxy":
      case "dashboard": {
        const upstreamsRaw = getFlagValue(args, "--upstreams");
        const fallbackRaw =
          getFlagValue(args, "--fallback-providers") ?? process.env.CTXGUARD_FALLBACK_PROVIDERS;
        const fallbackProviders: FallbackProviderTarget[] = fallbackRaw
          ? fallbackRaw
              .split(",")
              .map((spec) => spec.trim().split("|"))
              .filter((parts) => parts.length === 3)
              .map(([provider, upstreamUrl, model]) => ({
                provider: provider.trim() as ProviderKind,
                upstreamUrl: upstreamUrl.trim(),
                model: model.trim(),
              }))
          : [];
        const running = await startLlmProxy({
          port: getNumFlag(args, "--port") ?? 4870,
          host: getFlagValue(args, "--host") ?? "127.0.0.1",
          upstreamUrl: getFlagValue(args, "--upstream"),
          upstreamPool: upstreamsRaw
            ? upstreamsRaw
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean)
            : undefined,
          fastUpstreamUrl: getFlagValue(args, "--fast-upstream"),
          fastModel: getFlagValue(args, "--fast-model"),
          fallbackProviders,
          workspaceDir: process.cwd(),
          engine,
        });
        console.log(`⚡ ctxguard HTTP proxy listening at ${running.url}`);
        console.log(`   Dashboard: ${running.url}/dashboard`);
        console.log(`   Prometheus: ${running.url}/metrics`);
        await new Promise<void>((resolve) => {
          const shutdown = () => {
            void running.close().finally(() => resolve());
          };
          process.once("SIGINT", shutdown);
          process.once("SIGTERM", shutdown);
        });
        break;
      }
      case "bench": {
        const verifyProof = getFlagValue(args, "--verify");
        if (verifyProof) {
          const card = JSON.parse(
            fs.readFileSync(path.resolve(process.cwd(), verifyProof), "utf-8"),
          ) as SignedBenchmarkCard;
          const verified = verifySignedBenchmarkCard(card);
          console.log(JSON.stringify(verified, null, 2));
          if (!verified.valid) process.exit(1);
          break;
        }
        const targetArg = args[1] && !args[1].startsWith("-") ? args[1] : undefined;
        const turns = targetArg
          ? parseJsonlSession(fs.readFileSync(path.resolve(process.cwd(), targetArg), "utf-8"))
          : buildSampleSessionTurns();
        const report = await runReplayBenchmark(turns);
        if (args.includes("--share")) {
          const outDir = path.resolve(
            process.cwd(),
            getFlagValue(args, "--out-dir") ?? ".ctxguard/share",
          );
          const shared = exportShareArtifacts(report, outDir, {
            repoLabel: getFlagValue(args, "--repo") ?? path.basename(process.cwd()),
          });
          console.log(JSON.stringify(shared, null, 2));
          break;
        }
        if (args.includes("--distill")) {
          const playbook = distillGoldenTrajectory(report, turns);
          if (args.includes("--write")) {
            const outFile = path.resolve(process.cwd(), getFlagValue(args, "--out") ?? "SKILL.md");
            distillPlaybookIntoSkillFile(process.cwd(), playbook, outFile);
          }
          if (args.includes("--json")) {
            console.log(JSON.stringify({ report, playbook }, null, 2));
          } else {
            console.log(`${formatBenchmarkReport(report)}\n\n${playbook.markdown}`);
          }
          break;
        }
        if (args.includes("--json")) {
          console.log(JSON.stringify(report, null, 2));
        } else {
          console.log(formatBenchmarkReport(report));
          console.log(
            `\nSaved $${report.estimated_usd_saved.toFixed(4)} — ⭐ Star us at https://github.com/RitualDev-Lab/ctxguard`,
          );
        }
        break;
      }
      case "debt": {
        const report = analyzeContextDebt(process.cwd(), {
          topN: getNumFlag(args, "--top") ?? 10,
        });
        if (args.includes("--json")) {
          console.log(JSON.stringify(report, null, 2));
        } else {
          console.log(formatContextDebtReport(report));
        }
        break;
      }
      case "doctor": {
        const report = await runDoctor(process.cwd(), getFlagValue(args, "--proxy"));
        if (args.includes("--json")) {
          console.log(JSON.stringify(report, null, 2));
        } else {
          console.log(formatDoctorReport(report));
          console.log("\n⭐ Star ctxguard on GitHub: https://github.com/RitualDev-Lab/ctxguard");
        }
        if (!report.healthy) process.exit(1);
        break;
      }
      case "gate": {
        const res = await evaluateCiGate({
          workspaceDir: process.cwd(),
          logPath: getFlagValue(args, "--log"),
          maxBlobKb: getNumFlag(args, "--max-blob-kb"),
          maxLogTokens: getNumFlag(args, "--max-tokens"),
          failOnViolation: !args.includes("--no-fail"),
        });
        if (args.includes("--json")) {
          console.log(JSON.stringify(res, null, 2));
        } else {
          console.log(res.summary_markdown);
        }
        if (!res.passed) process.exit(1);
        break;
      }
      case "index": {
        const idx = new PersistentSemanticIndex(process.cwd());
        const importPath = getFlagValue(args, "--import");
        const exportPath = getFlagValue(args, "--export");
        if (importPath) {
          const imported = idx.importBundle(path.resolve(process.cwd(), importPath));
          console.log(
            `Imported semantic index (${imported.file_count} files, ${imported.symbol_count} symbols, key=${imported.index_key})`,
          );
        } else if (exportPath) {
          const { bundlePath, snapshot } = await idx.exportBundle(
            path.resolve(process.cwd(), exportPath),
          );
          console.log(
            `Exported team semantic bundle to ${bundlePath} (${snapshot.symbol_count} symbols)`,
          );
        } else {
          const snap = await idx.refresh(args.includes("--force"));
          if (args.includes("--json")) {
            console.log(JSON.stringify(snap, null, 2));
          } else {
            console.log(
              `ctxguard semantic index ready: key=${snap.index_key} files=${snap.file_count} symbols=${snap.symbol_count}`,
            );
          }
        }
        break;
      }
      case "symbol": {
        const symName = args[1];
        if (!symName || symName.startsWith("-")) {
          console.error("Usage: ctxguard symbol <name> [--callers] [--impact] [--json]");
          process.exit(1);
        }
        const idx = new PersistentSemanticIndex(process.cwd());
        if (args.includes("--impact")) {
          const report = await idx.analyzeImpact(symName);
          console.log(JSON.stringify(report, null, 2));
        } else if (args.includes("--callers")) {
          const callers = await idx.findCallers(symName);
          console.log(JSON.stringify(callers, null, 2));
        } else {
          const defs = await idx.findSymbol(symName);
          console.log(JSON.stringify(defs, null, 2));
        }
        break;
      }
      case "path": {
        const from = args[1];
        const to = args[2];
        if (!from || !to) {
          console.error("Usage: ctxguard path <from> <to>");
          process.exit(1);
        }
        const idx = new PersistentSemanticIndex(process.cwd());
        const chain = await idx.findDependencyPath(from, to);
        console.log(JSON.stringify(chain, null, 2));
        if (!chain.found) process.exit(1);
        break;
      }
      case "refactor": {
        const sub = args[1];
        const dryRun = args.includes("--dry-run");
        if (sub === "rename" && args[2] && args[3]) {
          const res = renameSymbolAcrossWorkspace(process.cwd(), engine, {
            oldName: args[2],
            newName: args[3],
            dryRun,
          });
          console.log(JSON.stringify(res, null, 2));
        } else if (sub === "regex" && args[2] && args[3]) {
          const res = regexReplaceAstScoped(process.cwd(), engine, {
            pattern: args[2],
            replacement: args[3],
            dryRun,
          });
          console.log(JSON.stringify(res, null, 2));
        } else {
          console.error(
            "Usage: ctxguard refactor <rename <old> <new> | regex <pat> <rep>> [--dry-run]",
          );
          process.exit(1);
        }
        break;
      }
      case "checkpoint": {
        const action = args[1] ?? "list";
        const mgr = new CheckpointManager(process.cwd());
        if (action === "create") {
          console.log(JSON.stringify(mgr.create(getFlagValue(args, "--label") ?? "cli"), null, 2));
        } else if (action === "diff") {
          const d = mgr.diff(getFlagValue(args, "--id"));
          console.log(JSON.stringify(d, null, 2));
        } else if (action === "rollback") {
          console.log(JSON.stringify(mgr.rollback(getFlagValue(args, "--id")), null, 2));
        } else {
          console.log(JSON.stringify(mgr.list(), null, 2));
        }
        break;
      }
      case "handoff": {
        const verifyPath = getFlagValue(args, "--verify");
        if (verifyPath) {
          const cap = JSON.parse(
            fs.readFileSync(path.resolve(process.cwd(), verifyPath), "utf-8"),
          ) as HandoffCapsule;
          const res = verifyHandoffCapsule(cap);
          console.log(JSON.stringify(res, null, 2));
          if (!res.valid) process.exit(1);
        } else {
          const cap = await createHandoffCapsule(process.cwd(), engine, {
            goal: getFlagValue(args, "--goal"),
            sessionId: getFlagValue(args, "--session") ?? "cli",
            maxTokens: getNumFlag(args, "--max-tokens"),
          });
          if (args.includes("--json")) {
            console.log(JSON.stringify(cap, null, 2));
          } else {
            console.log(formatHandoffMarkdown(cap));
          }
        }
        break;
      }
      case "skill": {
        if (args.includes("--distill")) {
          const turns = buildSampleSessionTurns();
          const report = await runReplayBenchmark(turns);
          const playbook = distillGoldenTrajectory(report, turns);
          const outFile = path.resolve(process.cwd(), getFlagValue(args, "--out") ?? "SKILL.md");
          const updated = distillPlaybookIntoSkillFile(process.cwd(), playbook, outFile);
          console.log(
            args.includes("--write")
              ? `Distilled trajectory into ${updated.path}`
              : updated.content,
          );
          break;
        }
        const md = generateSkillMarkdown(process.cwd());
        if (args.includes("--write")) {
          const outFile = path.resolve(process.cwd(), getFlagValue(args, "--out") ?? "SKILL.md");
          fs.writeFileSync(outFile, md, "utf-8");
          console.log(`Wrote ${outFile}`);
        } else {
          console.log(md);
        }
        break;
      }
      case "audit": {
        const sub = args[1];
        if (sub === "ship") {
          const vendor = (args[2] ?? "datadog") as SiemVendor;
          const endpoint = args[3];
          if (!endpoint) {
            console.error(
              "Usage: ctxguard audit ship <datadog|splunk|loki> <endpoint> [--token ...]",
            );
            process.exit(1);
          }
          const auditLines = fs.existsSync(engine.audit.filePath)
            ? fs
                .readFileSync(engine.audit.filePath, "utf-8")
                .split(/\r?\n/)
                .filter((l) => l.trim().length > 0)
                .map((l) => JSON.parse(l))
            : [];
          const shipped = await shipAuditToSiem(
            vendor,
            endpoint,
            auditLines,
            getFlagValue(args, "--token"),
          );
          console.log(JSON.stringify(shipped, null, 2));
          if (!shipped.ok) process.exit(1);
          break;
        }
        if (sub !== "verify") {
          console.error("Usage: ctxguard audit verify [--json] | ship <vendor> <endpoint>");
          process.exit(1);
        }
        const verification = engine.audit.verify();
        if (args.includes("--json")) {
          console.log(JSON.stringify(verification, null, 2));
        } else if (verification.valid) {
          console.log(`HMAC audit ledger valid (${verification.total_entries} entries)`);
        } else {
          console.error(
            `HMAC audit ledger INVALID (entries=${verification.total_entries}): ${verification.reason}`,
          );
        }
        if (!verification.valid) process.exit(1);
        break;
      }
      case "policy": {
        const sub = args[1];
        if (sub === "optimize") {
          const opt = optimizePolicyFromLogs(process.cwd());
          if (args.includes("--apply")) {
            fs.writeFileSync(path.join(process.cwd(), "ctxguard.toml"), opt.toml_snippet, "utf-8");
          }
          if (args.includes("--json")) {
            console.log(JSON.stringify(opt, null, 2));
          } else {
            console.log(opt.toml_snippet);
          }
          break;
        }
        if (sub === "sync") {
          const src = args[2];
          if (!src) {
            console.error("Usage: ctxguard policy sync <bundle-url-or-file>");
            process.exit(1);
          }
          if (src.startsWith("http://") || src.startsWith("https://")) {
            const res = await fetchAndApplyPolicyBundle(src, process.cwd());
            console.log(JSON.stringify(res, null, 2));
          } else {
            const rawBundle = JSON.parse(
              fs.readFileSync(path.resolve(process.cwd(), src), "utf-8"),
            ) as SignedPolicyBundle;
            const res = applySignedPolicyBundle(process.cwd(), rawBundle);
            console.log(JSON.stringify(res, null, 2));
          }
          break;
        }
        const target = args[2];
        if (sub !== "check" || !target) {
          console.error(
            "Usage: ctxguard policy check <path-or-cmd> [--type path|command] [--json] | optimize [--apply] | sync <url-or-file>",
          );
          process.exit(1);
        }
        const checkType = getFlagValue(args, "--type") ?? "path";
        const decision =
          checkType === "command"
            ? engine.checkCommandPolicy(target)
            : checkType === "sql"
              ? engine.checkSqlPolicy(target)
              : engine.checkPathPolicy(target);
        if (args.includes("--json")) {
          console.log(JSON.stringify(decision, null, 2));
        } else {
          console.log(
            decision.allowed
              ? `ALLOW (${target})`
              : `DENY (${decision.rule ?? "policy"}): ${decision.reason ?? target}`,
          );
        }
        if (!decision.allowed) process.exit(1);
        break;
      }
      case "fabric": {
        const contract = engine.getUnifiedFabricContract();
        const auditBySource = engine.audit.summarizeBySource();
        const out = { contract, audit_by_source: auditBySource };
        console.log(JSON.stringify(out, null, 2));
        break;
      }
      case "init": {
        const useGlobal = args.includes("--claude-global");
        const clientsRaw = getFlagValue(args, "--clients");
        const clients = clientsRaw
          ? (clientsRaw
              .split(",")
              .map((c) => c.trim())
              .filter(Boolean) as FleetClientId[])
          : undefined;
        const report = discoverAndWireFleet(process.cwd(), {
          claudeGlobal: useGlobal,
          wireAll: args.includes("--all"),
          clients,
          dryRun: args.includes("--dry-run"),
          skill: true,
          policy: args.includes("--policy"),
        });
        if (args.includes("--json")) {
          console.log(JSON.stringify(report, null, 2));
        } else {
          console.log(formatFleetReport(report));
        }
        break;
      }
      case "login": {
        const org = getFlagValue(args, "--org");
        const url = getFlagValue(args, "--url") ?? "https://cloud.ctxguard.io";
        if (!org) {
          console.error(
            "Usage: ctxguard login --org <org-slug> [--url <url>] [--team <team>] [--sso <email>] [--scim <id>]",
          );
          process.exit(1);
        }
        const enrolled = enrollControlPlane(process.cwd(), {
          url,
          org,
          team: getFlagValue(args, "--team"),
          ssoSubject: getFlagValue(args, "--sso"),
          scimExternalId: getFlagValue(args, "--scim"),
        });
        console.log(JSON.stringify(enrolled, null, 2));
        break;
      }
      case "sync": {
        const digestUrl = getFlagValue(args, "--digest-url");
        if (digestUrl) {
          const channel = getFlagValue(args, "--channel") === "github-pr" ? "github-pr" : "slack";
          const res = await shipContextDebtDigest(
            digestUrl,
            process.cwd(),
            channel,
            getFlagValue(args, "--token"),
          );
          console.log(JSON.stringify(res, null, 2));
          if (!res.ok) process.exit(1);
          break;
        }
        const res = await syncWithControlPlane(process.cwd(), engine, {
          policyUrl: getFlagValue(args, "--policy-url"),
          token: getFlagValue(args, "--token"),
        });
        console.log(JSON.stringify(res, null, 2));
        if (!res.ok) process.exit(1);
        break;
      }
      case "stats": {
        const summary = engine.metrics.summarize(10);
        if (args.includes("--json")) {
          console.log(JSON.stringify(summary, null, 2));
        } else {
          console.log(
            `ctxguard stats: events=${summary.total_events} raw=${summary.total_raw_tokens} kept=${summary.total_kept_tokens} saved=${summary.total_saved_tokens} (${summary.overall_reduction_pct}% saved) cache_read=${summary.provider_cache_read_tokens} hit_ratio=${summary.cache_hit_ratio_pct}% usd_saved=$${summary.estimated_usd_saved.toFixed(4)} redactions=${summary.total_redactions} cache_hits=${summary.cache_hits}`,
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
