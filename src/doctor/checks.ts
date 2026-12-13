import fs from "node:fs";
import path from "node:path";
import {
  CtxGuardEngine,
  findGoProxyBinary,
  findRustCoreBinary,
  platformPackageName,
} from "../core/engine.js";
import { discoverAndWireFleet } from "../integrations/fleet.js";
import { stripTrailingSlashes } from "../utils/string.js";

export interface DoctorCheckItem {
  name: string;
  status: "ok" | "warn" | "fail";
  detail: string;
}

export interface DoctorReport {
  healthy: boolean;
  platform: string;
  arch: string;
  node_version: string;
  active_backend: "rust" | "ts-fallback";
  platform_package: string | null;
  checks: DoctorCheckItem[];
}

async function pingLocalProxy(url: string): Promise<boolean> {
  try {
    const res = await fetch(`${stripTrailingSlashes(url)}/healthz`, {
      signal: AbortSignal.timeout(1000),
    });
    return res.ok;
  } catch {
    return false;
  }
}

/**
 * Runs Phase 4 diagnostics covering native binaries, policy config, HMAC audit integrity,
 * Claude/MCP hooks, adaptive budgeting config, and optional proxy endpoint health.
 */
export async function runDoctor(
  workspaceDir = process.cwd(),
  proxyUrl = process.env.CTXGUARD_PROXY_URL ?? "http://127.0.0.1:4870",
): Promise<DoctorReport> {
  const checks: DoctorCheckItem[] = [];
  const rustBin = findRustCoreBinary(workspaceDir);
  const goBin = findGoProxyBinary(workspaceDir);
  const pkgName = platformPackageName();

  checks.push(
    rustBin
      ? {
          name: "rust_core_binary",
          status: "ok",
          detail: `Resolved native Rust core at ${rustBin} (Tree-sitter AST + tiktoken-rs active)`,
        }
      : {
          name: "rust_core_binary",
          status: "ok",
          detail: `Running zero-dependency ts-fallback engine (install ${pkgName ?? "native binary"} or run 'cargo build --release' for native Tree-sitter AST & tiktoken-rs speed)`,
        },
  );

  checks.push(
    goBin
      ? { name: "go_proxy_binary", status: "ok", detail: `Resolved at ${goBin}` }
      : {
          name: "go_proxy_binary",
          status: "ok",
          detail:
            "Using built-in TypeScript proxy ('ctxguard proxy'); optional Go binary not built",
        },
  );

  const engine = new CtxGuardEngine(workspaceDir);
  try {
    const hasPolicy =
      fs.existsSync(path.join(workspaceDir, "ctxguard.toml")) ||
      fs.existsSync(path.join(workspaceDir, ".ctxguard", "policy.toml"));
    checks.push({
      name: "sandbox_policy",
      status: "ok",
      detail: `${hasPolicy ? "Loaded workspace TOML" : "Using defaults"} (adaptive_budget=${engine.policy.adaptive_budget}, max_identical_failures=${engine.policy.max_identical_failures})`,
    });

    const audit = engine.audit.verify();
    checks.push({
      name: "hmac_audit_ledger",
      status: audit.valid ? "ok" : "fail",
      detail: audit.valid
        ? `Chain verified (${audit.total_entries} entries)`
        : `Corrupted/tampered ledger: ${audit.reason ?? "unknown"}`,
    });

    const hasClaude = fs.existsSync(path.join(workspaceDir, ".claude", "settings.json"));
    const hasMcp = fs.existsSync(path.join(workspaceDir, ".mcp.json"));
    checks.push({
      name: "agent_hooks",
      status: hasClaude && hasMcp ? "ok" : "warn",
      detail: `claude_hooks=${hasClaude}, mcp_json=${hasMcp}`,
    });

    const fleetScan = discoverAndWireFleet(workspaceDir, { dryRun: true });
    checks.push({
      name: "fleet_clients",
      status: fleetScan.summary.discovered > 0 ? "ok" : "warn",
      detail: `discovered=${fleetScan.summary.discovered}/${fleetScan.summary.total_supported} (${fleetScan.clients
        .filter((c) => c.detected)
        .map((c) => c.id)
        .join(", ")})`,
    });

    const summary = engine.metrics.summarize(10);
    checks.push({
      name: "telemetry_cache_metrics",
      status: "ok",
      detail: `events=${summary.total_events}, reduction=${summary.overall_reduction_pct}%, cache_hit_ratio=${summary.cache_hit_ratio_pct}%, usd_saved=$${summary.estimated_usd_saved.toFixed(4)}`,
    });

    const proxyUp = await pingLocalProxy(proxyUrl);
    checks.push({
      name: "llm_proxy_health",
      status: proxyUp ? "ok" : "warn",
      detail: proxyUp
        ? `Reachable at ${proxyUrl}/healthz`
        : `Not running on ${proxyUrl} (start with 'ctxguard proxy')`,
    });

    return {
      healthy: checks.every((c) => c.status !== "fail"),
      platform: process.platform,
      arch: process.arch,
      node_version: process.version,
      active_backend: engine.activeBackend,
      platform_package: pkgName,
      checks,
    };
  } finally {
    engine.close();
  }
}

export function formatDoctorReport(report: DoctorReport): string {
  const engineSummary =
    report.active_backend === "rust"
      ? "rust (native Tree-sitter AST + tiktoken-rs tokenization)"
      : "ts-fallback (pure TypeScript runtime active; add native Rust binary for full Tree-sitter AST speed)";
  const lines = [
    `ctxguard doctor (${report.platform}-${report.arch}, Node ${report.node_version})`,
    `  Engine: ${engineSummary}`,
  ];
  for (const item of report.checks) {
    const icon = item.status === "ok" ? "[OK]" : item.status === "warn" ? "[WARN]" : "[FAIL]";
    lines.push(`  ${icon} ${item.name}: ${item.detail}`);
  }
  return lines.join("\n");
}
