import fs from "node:fs";
import path from "node:path";
import { evaluateCiGate } from "../action/gate.js";
import {
  buildSampleSessionTurns,
  createSignedBenchmarkCard,
  distillGoldenTrajectory,
  exportShareArtifacts,
  formatBenchmarkReport,
  parseJsonlSession,
  runReplayBenchmark,
  verifySignedBenchmarkCard,
} from "../bench/runner.js";
import { type SignedBenchmarkCard, renderShareMarkdownCard } from "../bench/share-badge.js";
import { CheckpointManager } from "../core/checkpoint.js";
import type { CtxGuardEngine } from "../core/engine.js";
import { formatDoctorReport, runDoctor } from "../doctor/checks.js";
import {
  type HandoffCapsule,
  createHandoffCapsule,
  formatHandoffMarkdown,
  verifyHandoffCapsule,
} from "../handoff/capsule.js";
import { processClaudeHook } from "../hooks/claude.js";
import { PersistentSemanticIndex } from "../index/semantic-index.js";
import {
  type FleetClientId,
  discoverAndWireFleet,
  discoverMultiUserFleet,
  formatFleetReport,
} from "../integrations/fleet.js";
import { regexReplaceAstScoped, renameSymbolAcrossWorkspace } from "../mcp/refactor.js";
import { createCtxGuardMcpServer } from "../mcp/server.js";
import { startLlmProxy } from "../proxy/llm-proxy.js";
import type { FallbackProviderTarget, ProviderKind } from "../proxy/router.js";
import {
  type SignedPolicyBundle,
  applySignedPolicyBundle,
  fetchAndApplyPolicyBundle,
} from "../security/policy-bundle.js";
import { optimizePolicyFromLogs } from "../security/tuner.js";
import { distillPlaybookIntoSkillFile, generateSkillMarkdown } from "../skill/generator.js";
import { analyzeContextDebt, formatContextDebtReport } from "../telemetry/context-debt.js";
import {
  enrollControlPlane,
  shipContextDebtDigest,
  syncWithControlPlane,
} from "../telemetry/control-plane.js";
import { type SiemVendor, shipAuditToSiem } from "../telemetry/siem.js";
import { getFlagValue, getNumFlag, readAllStdin } from "./helpers.js";
import { runWrapCommand } from "./wrap-cmd.js";

export async function dispatchCliCommand(
  cmd: string,
  args: string[],
  engine: CtxGuardEngine,
): Promise<{ keepEngineOpen?: boolean }> {
  switch (cmd) {
    case "wrap": {
      const code = await runWrapCommand(args.slice(1), engine);
      engine.close();
      process.exit(code);
      return {};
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
      return {};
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
      return {};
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
      console.log(args.includes("--json") ? JSON.stringify(res, null, 2) : res.output);
      return {};
    }
    case "mcp": {
      engine.close();
      const mcp = createCtxGuardMcpServer(process.cwd());
      await mcp.start();
      return { keepEngineOpen: true };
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
      return {};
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
            .filter((parts) => parts.length >= 3)
            .map(([provider, upstreamUrl, model, apiKey]) => ({
              provider: provider.trim() as ProviderKind,
              upstreamUrl: upstreamUrl.trim(),
              model: model.trim(),
              ...(apiKey ? { apiKey: apiKey.trim() } : {}),
            }))
        : [];
      const running = await startLlmProxy({
        port: getNumFlag(args, "--port") ?? 4870,
        host: getFlagValue(args, "--host") ?? "127.0.0.1",
        apiKey: getFlagValue(args, "--api-key"),
        requireAuth: args.includes("--require-auth"),
        maxSessions: getNumFlag(args, "--max-sessions"),
        sessionTtlMs: getNumFlag(args, "--session-ttl-ms"),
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
      return {};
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
        return {};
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
        return {};
      }
      if (args.includes("--distill")) {
        const playbook = distillGoldenTrajectory(report, turns);
        if (args.includes("--write")) {
          const outFile = path.resolve(process.cwd(), getFlagValue(args, "--out") ?? "SKILL.md");
          distillPlaybookIntoSkillFile(process.cwd(), playbook, outFile);
        }
        console.log(
          args.includes("--json")
            ? JSON.stringify({ report, playbook }, null, 2)
            : `${formatBenchmarkReport(report)}\n\n${playbook.markdown}`,
        );
        return {};
      }
      if (args.includes("--markdown")) {
        const card = createSignedBenchmarkCard(report, {
          repoLabel: getFlagValue(args, "--repo") ?? path.basename(process.cwd()),
        });
        console.log(renderShareMarkdownCard(card).trimEnd());
        return {};
      }
      if (args.includes("--json")) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        console.log(formatBenchmarkReport(report));
        console.log(
          `\nSaved $${report.estimated_usd_saved.toFixed(4)} — Shareable Markdown: npx -y @ritualdev-lab/ctxguard bench --sample --markdown (or --share)`,
        );
        const nextCmd = targetArg
          ? `npx -y @ritualdev-lab/ctxguard bench ${targetArg} --distill --write`
          : "npx -y @ritualdev-lab/ctxguard init --dry-run  # or: npx -y @ritualdev-lab/ctxguard wrap -- npm test";
        console.log(`Next: ${nextCmd}`);
      }
      return {};
    }
    case "debt": {
      const report = analyzeContextDebt(process.cwd(), {
        topN: getNumFlag(args, "--top") ?? 10,
      });
      console.log(
        args.includes("--json") ? JSON.stringify(report, null, 2) : formatContextDebtReport(report),
      );
      return {};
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
      return {};
    }
    case "gate": {
      const res = await evaluateCiGate({
        workspaceDir: process.cwd(),
        logPath: getFlagValue(args, "--log"),
        maxBlobKb: getNumFlag(args, "--max-blob-kb"),
        maxLogTokens: getNumFlag(args, "--max-tokens"),
        failOnViolation: !args.includes("--no-fail"),
      });
      console.log(args.includes("--json") ? JSON.stringify(res, null, 2) : res.summary_markdown);
      if (!res.passed) process.exit(1);
      return {};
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
        const exported = await idx.exportBundle(path.resolve(process.cwd(), exportPath));
        console.log(JSON.stringify(exported, null, 2));
      } else {
        const snap = await idx.refresh();
        console.log(
          JSON.stringify(
            {
              index_key: snap.index_key,
              file_count: snap.file_count,
              symbol_count: snap.symbol_count,
            },
            null,
            2,
          ),
        );
      }
      return {};
    }
    case "symbol": {
      const symName = args[1];
      if (!symName || symName.startsWith("-")) {
        console.error("Usage: ctxguard symbol <name> [--callers] [--impact] [--depth N]");
        process.exit(1);
      }
      const idx = new PersistentSemanticIndex(process.cwd());
      if (args.includes("--impact")) {
        console.log(
          JSON.stringify(
            await idx.analyzeImpact(symName, getNumFlag(args, "--depth") ?? 2),
            null,
            2,
          ),
        );
      } else if (args.includes("--callers")) {
        console.log(JSON.stringify(await idx.findCallers(symName), null, 2));
      } else {
        console.log(JSON.stringify(await idx.findSymbol(symName), null, 2));
      }
      return {};
    }
    case "path": {
      const from = args[1];
      const to = args[2];
      if (!from || !to) {
        console.error("Usage: ctxguard path <from-symbol-or-file> <to-symbol-or-file>");
        process.exit(1);
      }
      const idx = new PersistentSemanticIndex(process.cwd());
      const chain = await idx.findDependencyPath(from, to);
      console.log(JSON.stringify(chain, null, 2));
      if (!chain.found) process.exit(1);
      return {};
    }
    case "refactor": {
      const sub = args[1];
      const dryRun = args.includes("--dry-run");
      if (sub === "rename" && args[2] && args[3]) {
        console.log(
          JSON.stringify(
            renameSymbolAcrossWorkspace(process.cwd(), engine, {
              oldName: args[2],
              newName: args[3],
              dryRun,
            }),
            null,
            2,
          ),
        );
      } else if (sub === "regex" && args[2] && args[3]) {
        console.log(
          JSON.stringify(
            regexReplaceAstScoped(process.cwd(), engine, {
              pattern: args[2],
              replacement: args[3],
              dryRun,
            }),
            null,
            2,
          ),
        );
      } else {
        console.error(
          "Usage: ctxguard refactor <rename <old> <new> | regex <pat> <rep>> [--dry-run]",
        );
        process.exit(1);
      }
      return {};
    }
    case "checkpoint": {
      const action = args[1] ?? "list";
      const mgr = new CheckpointManager(process.cwd());
      if (action === "create") {
        console.log(JSON.stringify(mgr.create(getFlagValue(args, "--label") ?? "cli"), null, 2));
      } else if (action === "diff") {
        console.log(JSON.stringify(mgr.diff(getFlagValue(args, "--id")), null, 2));
      } else if (action === "rollback") {
        console.log(JSON.stringify(mgr.rollback(getFlagValue(args, "--id")), null, 2));
      } else {
        console.log(JSON.stringify(mgr.list(), null, 2));
      }
      return {};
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
        console.log(
          args.includes("--json") ? JSON.stringify(cap, null, 2) : formatHandoffMarkdown(cap),
        );
      }
      return {};
    }
    case "skill": {
      if (args.includes("--distill")) {
        const turns = buildSampleSessionTurns();
        const report = await runReplayBenchmark(turns);
        const playbook = distillGoldenTrajectory(report, turns);
        const outFile = path.resolve(process.cwd(), getFlagValue(args, "--out") ?? "SKILL.md");
        const updated = distillPlaybookIntoSkillFile(process.cwd(), playbook, outFile);
        console.log(
          args.includes("--write") ? `Distilled trajectory into ${updated.path}` : updated.content,
        );
        return {};
      }
      const md = generateSkillMarkdown(process.cwd());
      if (args.includes("--write")) {
        const outFile = path.resolve(process.cwd(), getFlagValue(args, "--out") ?? "SKILL.md");
        fs.writeFileSync(outFile, md, "utf-8");
        console.log(`Wrote ${outFile}`);
      } else {
        console.log(md);
      }
      return {};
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
        return {};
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
      return {};
    }
    case "policy": {
      const sub = args[1];
      if (sub === "optimize") {
        const opt = optimizePolicyFromLogs(process.cwd());
        if (args.includes("--apply")) {
          fs.writeFileSync(path.join(process.cwd(), "ctxguard.toml"), opt.toml_snippet, "utf-8");
        }
        console.log(args.includes("--json") ? JSON.stringify(opt, null, 2) : opt.toml_snippet);
        return {};
      }
      if (sub === "sync") {
        const src = args[2];
        if (!src) {
          console.error("Usage: ctxguard policy sync <bundle-url-or-file>");
          process.exit(1);
        }
        if (src.startsWith("http://") || src.startsWith("https://")) {
          console.log(JSON.stringify(await fetchAndApplyPolicyBundle(src, process.cwd()), null, 2));
        } else {
          const rawBundle = JSON.parse(
            fs.readFileSync(path.resolve(process.cwd(), src), "utf-8"),
          ) as SignedPolicyBundle;
          console.log(JSON.stringify(applySignedPolicyBundle(process.cwd(), rawBundle), null, 2));
        }
        return {};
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
      return {};
    }
    case "fabric": {
      const contract = engine.getUnifiedFabricContract();
      const auditBySource = engine.audit.summarizeBySource();
      console.log(JSON.stringify({ contract, audit_by_source: auditBySource }, null, 2));
      return {};
    }
    case "init": {
      const clientsRaw = getFlagValue(args, "--clients");
      const clients = clientsRaw
        ? (clientsRaw
            .split(",")
            .map((c) => c.trim())
            .filter(Boolean) as FleetClientId[])
        : undefined;
      const allUsers = args.includes("--all-users");
      const report = allUsers
        ? discoverMultiUserFleet({
            allUsers: true,
            wireAll: args.includes("--all"),
            clients,
            dryRun: args.includes("--dry-run"),
          })
        : discoverAndWireFleet(process.cwd(), {
            claudeGlobal: args.includes("--claude-global"),
            wireAll: args.includes("--all"),
            clients,
            dryRun: args.includes("--dry-run"),
            skill: true,
            policy: args.includes("--policy"),
          });
      console.log(
        args.includes("--json") ? JSON.stringify(report, null, 2) : formatFleetReport(report),
      );
      return {};
    }
    case "login": {
      const org = getFlagValue(args, "--org");
      const url = getFlagValue(args, "--url") ?? "https://shield.ritualdev.in";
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
      console.log(
        JSON.stringify(
          {
            status: "enrolled",
            version: enrolled.version,
            control_plane_url: url,
            org,
            enrolled_at: enrolled.enrolled_at,
          },
          null,
          2,
        ),
      );
      return {};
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
        return {};
      }
      const res = await syncWithControlPlane(process.cwd(), engine, {
        policyUrl: getFlagValue(args, "--policy-url"),
        token: getFlagValue(args, "--token"),
      });
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exit(1);
      return {};
    }
    case "stats": {
      const summary = engine.metrics.summarize(10);
      console.log(
        args.includes("--json")
          ? JSON.stringify(summary, null, 2)
          : `ctxguard stats: events=${summary.total_events} raw=${summary.total_raw_tokens} kept=${summary.total_kept_tokens} saved=${summary.total_saved_tokens} (${summary.overall_reduction_pct}% saved) cache_read=${summary.provider_cache_read_tokens} hit_ratio=${summary.cache_hit_ratio_pct}% usd_saved=$${summary.estimated_usd_saved.toFixed(4)} redactions=${summary.total_redactions} cache_hits=${summary.cache_hits}`,
      );
      return {};
    }
    default:
      console.error(`Unknown command '${cmd}'. Run 'ctxguard --help' for usage.`);
      process.exit(1);
  }
}
