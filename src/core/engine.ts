import { type ChildProcessByStdio, spawn } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import type { Readable, Writable } from "node:stream";
import {
  type CowSandboxOptions,
  type CowSandboxResult,
  runCowSandboxedCommand,
} from "../sandbox/cow-runner.js";
import {
  type AuditEntry,
  type AuditSource,
  type AuditVerifyResult,
  HmacAuditLedger,
} from "../security/audit.js";
import { SessionCircuitBreaker } from "../security/circuit-breaker.js";
import {
  type CtxGuardPolicy,
  type PolicyDecision,
  type UnifiedSecurityFabricContract,
  buildUnifiedFabricContract,
  evaluateCommandPolicy,
  evaluatePathPolicy,
  evaluateSqlPolicy,
  loadWorkspacePolicy,
} from "../security/policy.js";
import { SessionSecretVault } from "../security/vault.js";
import { SavingsMetricsStore, estimateUsdSaved } from "../telemetry/metrics.js";
import type { CompactOptions, OptimizeResult, ReadFileOptions } from "../types.js";
import { FallbackEngine } from "./ts-fallback.js";

interface PendingCall {
  resolve: (res: unknown) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

const require = createRequire(import.meta.url);

export function platformPackageName(
  platform = process.platform,
  arch = process.arch,
): string | null {
  const key = `${platform}-${arch}`;
  if (key === "win32-x64") return "@ritualdev-lab/ctxguard-win32-x64";
  if (key === "linux-x64") return "@ritualdev-lab/ctxguard-linux-x64";
  if (key === "linux-arm64") return "@ritualdev-lab/ctxguard-linux-arm64";
  if (key === "darwin-arm64") return "@ritualdev-lab/ctxguard-darwin-arm64";
  if (key === "darwin-x64") return "@ritualdev-lab/ctxguard-darwin-x64";
  return null;
}

/**
 * Resolves a prebuilt native binary (`ctxguard-core` or `ctxguard-proxy`) from env overrides,
 * local builds, optional npm platform packages, or ~/.ctxguard/bin.
 */
export function findNativeBinary(
  baseName: "ctxguard-core" | "ctxguard-proxy",
  cwd = process.cwd(),
): string | null {
  const exe = process.platform === "win32" ? `${baseName}.exe` : baseName;
  const envVar = baseName === "ctxguard-core" ? "CTXGUARD_CORE_BIN" : "CTXGUARD_PROXY_BIN";
  const envBin = process.env[envVar];
  if (envBin && fs.existsSync(envBin)) return envBin;

  const candidates = [
    path.join(cwd, "target", "release", exe),
    path.join(cwd, "target", "debug", exe),
    path.join(cwd, "go-proxy", exe),
    path.join(os.homedir(), ".ctxguard", "bin", exe),
  ];

  const pkgName = platformPackageName();
  if (pkgName) {
    candidates.push(path.join(cwd, "packages", pkgName.replace("@ritualdev-lab/", ""), "bin", exe));
    candidates.push(path.join(cwd, "node_modules", pkgName, "bin", exe));
    try {
      const pkgJsonPath = require.resolve(`${pkgName}/package.json`);
      candidates.push(path.join(path.dirname(pkgJsonPath), "bin", exe));
    } catch (err: unknown) {
      if (
        (err as NodeJS.ErrnoException)?.code !== "MODULE_NOT_FOUND" &&
        process.env.CTXGUARD_DEBUG === "1"
      ) {
        process.stderr.write(`[ctxguard:engine] native package probe warning: ${String(err)}\n`);
      }
    }
  }

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

/**
 * Resolves the compiled `ctxguard-core` Rust binary when present.
 */
export function findRustCoreBinary(cwd = process.cwd()): string | null {
  return findNativeBinary("ctxguard-core", cwd);
}

/**
 * Resolves the compiled `ctxguard-proxy` Go binary when present.
 */
export function findGoProxyBinary(cwd = process.cwd()): string | null {
  return findNativeBinary("ctxguard-proxy", cwd);
}

type WorkerProc = ChildProcessByStdio<Writable, Readable, null>;

class RustRpcWorker {
  private proc: WorkerProc | null = null;
  private reqId = 1;
  private readonly pending = new Map<number, PendingCall>();

  constructor(
    private readonly binPath: string,
    private readonly onDiagnostic?: (message: string) => void,
  ) {}

  private rejectAllPending(reason: string): void {
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(new Error(reason));
      this.pending.delete(id);
    }
  }

  private ensureStarted(): WorkerProc {
    if (this.proc && !this.proc.killed) {
      return this.proc;
    }

    const child = spawn(this.binPath, [], {
      stdio: ["pipe", "pipe", "ignore"],
    });

    child.on("error", (err) => {
      this.rejectAllPending(`ctxguard-core spawn error: ${err.message}`);
      this.proc = null;
    });

    child.stdin.on("error", (err) => {
      this.rejectAllPending(`ctxguard-core stdin error: ${err.message}`);
      this.proc = null;
    });

    const rl = readline.createInterface({
      input: child.stdout,
      crlfDelay: Number.POSITIVE_INFINITY,
    });
    rl.on("line", (line) => {
      try {
        const msg = JSON.parse(line) as {
          id?: number;
          ok?: boolean;
          result?: OptimizeResult;
          error?: string;
        };
        if (typeof msg.id !== "number") return;
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        clearTimeout(entry.timer);
        this.pending.delete(msg.id);

        if (msg.ok && msg.result !== undefined) {
          if (typeof msg.result === "object" && msg.result !== null && "output" in msg.result) {
            entry.resolve({ ...msg.result, backend: "rust" });
          } else {
            entry.resolve(msg.result);
          }
        } else {
          entry.reject(new Error(msg.error ?? "ctxguard-core error"));
        }
      } catch (err: unknown) {
        this.onDiagnostic?.(
          `Ignored non-JSON stdout line from ctxguard-core: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    });

    child.on("exit", () => {
      rl.close();
      this.rejectAllPending("ctxguard-core worker exited");
      this.proc = null;
    });

    this.proc = child;
    return child;
  }

  call<T = OptimizeResult>(payload: Record<string, unknown>, timeoutMs = 4000): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const child = this.ensureStarted();
      const id = this.reqId;
      this.reqId += 1;

      const timer = setTimeout(() => {
        this.pending.delete(id);
        // Recycle wedged worker so subsequent RPC calls spawn a fresh process.
        this.close();
        this.rejectAllPending("ctxguard-core RPC timeout (worker recycled)");
        reject(new Error("ctxguard-core RPC timeout"));
      }, timeoutMs);

      this.pending.set(id, {
        resolve: resolve as (res: unknown) => void,
        reject,
        timer,
      });
      try {
        child.stdin.write(`${JSON.stringify({ id, ...payload })}\n`);
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  close(): void {
    if (this.proc && !this.proc.killed) {
      this.proc.kill();
    }
    this.proc = null;
  }
}

/**
 * Primary ContextGuard gateway engine. Dispatches to native Rust (`ctxguard-core`)
 * with Tree-sitter + tiktoken-rs when built, and falls back seamlessly to TypeScript.
 */
export class CtxGuardEngine {
  private readonly fallback = new FallbackEngine();
  private readonly worker: RustRpcWorker | null;
  public readonly metrics: SavingsMetricsStore;
  public readonly audit: HmacAuditLedger;
  public readonly circuit: SessionCircuitBreaker;
  public readonly vault: SessionSecretVault;
  public readonly diagnostics: string[] = [];
  public policy: CtxGuardPolicy;

  constructor(
    private readonly workspaceDir = process.cwd(),
    disableRust = false,
  ) {
    const bin = disableRust ? null : findRustCoreBinary(workspaceDir);
    this.worker = bin ? new RustRpcWorker(bin, (msg) => this.recordDiagnostic(msg)) : null;
    this.metrics = new SavingsMetricsStore(workspaceDir);
    this.audit = new HmacAuditLedger(workspaceDir);
    this.circuit = new SessionCircuitBreaker(workspaceDir);
    this.vault = new SessionSecretVault(workspaceDir);
    this.policy = loadWorkspacePolicy(workspaceDir);
  }

  private recordDiagnostic(message: string): void {
    this.diagnostics.push(message);
    if (this.diagnostics.length > 50) {
      this.diagnostics.shift();
    }
    if (process.env.CTXGUARD_DEBUG === "1") {
      process.stderr.write(`[ctxguard:engine] ${message}\n`);
    }
  }

  get rootDir(): string {
    return this.workspaceDir;
  }

  reloadPolicy(): CtxGuardPolicy {
    this.policy = loadWorkspacePolicy(this.workspaceDir);
    return this.policy;
  }

  checkPathPolicy(targetPath: string): PolicyDecision {
    return evaluatePathPolicy(this.workspaceDir, targetPath, this.policy);
  }

  checkCommandPolicy(command: string): PolicyDecision {
    return evaluateCommandPolicy(command, this.policy);
  }

  checkSqlPolicy(sql: string): PolicyDecision {
    return evaluateSqlPolicy(sql, this.policy);
  }

  getUnifiedFabricContract(): UnifiedSecurityFabricContract {
    return buildUnifiedFabricContract(this.workspaceDir, this.policy);
  }

  async runInCowSandbox(
    command: string,
    options: CowSandboxOptions = {},
  ): Promise<CowSandboxResult> {
    return runCowSandboxedCommand(this.workspaceDir, command, this, options);
  }

  async checkPolicyViaRust(
    kind: "path" | "command" | "sql",
    target: string,
  ): Promise<PolicyDecision> {
    if (this.worker) {
      try {
        return await this.worker.call<PolicyDecision>({
          op: "check_policy",
          kind,
          target,
          workspace: this.workspaceDir,
        });
      } catch (err: unknown) {
        this.recordDiagnostic(
          `Rust checkPolicy RPC fallback (${kind}): ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
    if (kind === "command") return this.checkCommandPolicy(target);
    if (kind === "sql") return this.checkSqlPolicy(target);
    return this.checkPathPolicy(target);
  }

  async verifyAuditViaRust(entries: AuditEntry[], secret?: string): Promise<AuditVerifyResult> {
    if (this.worker) {
      try {
        return await this.worker.call<AuditVerifyResult>({
          op: "verify_audit",
          entries,
          secret: secret ?? null,
        });
      } catch (err: unknown) {
        this.recordDiagnostic(
          `Rust verifyAudit RPC fallback: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
    return this.audit.verify();
  }

  recordAudit(input: {
    actor?: string;
    session_id?: string;
    source?: AuditSource;
    trace_id?: string;
    action: string;
    target: string;
    decision: "allow" | "deny";
    redactions_count?: number;
    raw_tokens?: number;
    kept_tokens?: number;
  }): void {
    this.audit.append({
      actor: input.actor,
      session_id: input.session_id,
      source: input.source,
      trace_id: input.trace_id,
      action: input.action,
      target: input.target,
      decision: input.decision,
      redactions_count: input.redactions_count ?? 0,
      raw_tokens: input.raw_tokens ?? 0,
      kept_tokens: input.kept_tokens ?? 0,
    });
  }

  get activeBackend(): "rust" | "ts-fallback" {
    return this.worker ? "rust" : "ts-fallback";
  }

  async readFile(
    filePath: string,
    content: string,
    options: ReadFileOptions = {},
    recordCommand = "read",
  ): Promise<OptimizeResult> {
    const useAdaptive = options.adaptiveBudget ?? this.policy.adaptive_budget;
    let result: OptimizeResult;
    if (this.worker) {
      try {
        result = await this.worker.call({
          op: "read_file",
          session_id: options.sessionId ?? "default",
          path: filePath,
          content,
          start_line: options.startLine ?? null,
          end_line: options.endLine ?? null,
          max_tokens: options.maxTokens ?? null,
          full: Boolean(options.full),
          turn: options.turn ?? null,
          adaptive_budget: useAdaptive,
        });
      } catch (err: unknown) {
        this.recordDiagnostic(
          `Rust readFile RPC fallback (${filePath}): ${err instanceof Error ? err.message : String(err)}`,
        );
        result = this.fallback.readFile(filePath, content, {
          ...options,
          adaptiveBudget: useAdaptive,
        });
      }
    } else {
      result = this.fallback.readFile(filePath, content, {
        ...options,
        adaptiveBudget: useAdaptive,
      });
    }

    this.circuit.recordTokens(options.sessionId ?? "default", result.kept_tokens);
    this.record(recordCommand, result, options.userId, options.sessionId);
    return result;
  }

  async compactLog(
    raw: string,
    maxTokens?: number,
    recordCommand = "log",
    userId?: string,
    sessionId = "default",
    turn?: number,
    adaptiveBudget?: boolean,
  ): Promise<OptimizeResult> {
    const useAdaptive = adaptiveBudget ?? this.policy.adaptive_budget;
    let result: OptimizeResult;
    if (this.worker) {
      try {
        result = await this.worker.call({
          op: "compact_log",
          raw,
          max_tokens: maxTokens ?? null,
          session_id: sessionId,
          turn: turn ?? null,
          adaptive_budget: useAdaptive,
        });
      } catch (err: unknown) {
        this.recordDiagnostic(
          `Rust compactLog RPC fallback: ${err instanceof Error ? err.message : String(err)}`,
        );
        result = this.fallback.compactLog(raw, maxTokens, {
          sessionId,
          turn,
          adaptiveBudget: useAdaptive,
          workspaceDir: this.workspaceDir,
        });
      }
    } else {
      result = this.fallback.compactLog(raw, maxTokens, {
        sessionId,
        turn,
        adaptiveBudget: useAdaptive,
        workspaceDir: this.workspaceDir,
      });
    }

    this.circuit.recordTokens(sessionId, result.kept_tokens);
    this.record(recordCommand, result, userId, sessionId);
    return result;
  }

  async foldJson(
    raw: string,
    maxTokens?: number,
    recordCommand = "json",
    userId?: string,
    sessionId = "default",
    turn?: number,
    adaptiveBudget?: boolean,
  ): Promise<OptimizeResult> {
    const useAdaptive = adaptiveBudget ?? this.policy.adaptive_budget;
    let result: OptimizeResult;
    if (this.worker) {
      try {
        result = await this.worker.call({
          op: "fold_json",
          raw,
          max_tokens: maxTokens ?? null,
          session_id: sessionId,
          turn: turn ?? null,
          adaptive_budget: useAdaptive,
        });
      } catch (err: unknown) {
        this.recordDiagnostic(
          `Rust foldJson RPC fallback: ${err instanceof Error ? err.message : String(err)}`,
        );
        result = this.fallback.foldJson(raw, maxTokens, {
          sessionId,
          turn,
          adaptiveBudget: useAdaptive,
        });
      }
    } else {
      result = this.fallback.foldJson(raw, maxTokens, {
        sessionId,
        turn,
        adaptiveBudget: useAdaptive,
      });
    }

    this.circuit.recordTokens(sessionId, result.kept_tokens);
    this.record(recordCommand, result, userId, sessionId);
    return result;
  }

  async compactAuto(raw: string, options: CompactOptions = {}): Promise<OptimizeResult> {
    const mode = options.mode ?? "auto";
    if (mode === "json") {
      return this.foldJson(
        raw,
        options.maxTokens,
        "compact:json",
        options.userId,
        options.sessionId,
        options.turn,
        options.adaptiveBudget,
      );
    }
    if (mode === "code") {
      return this.readFile(
        options.filenameHint ?? "snippet.ts",
        raw,
        {
          maxTokens: options.maxTokens,
          userId: options.userId,
          sessionId: options.sessionId,
          turn: options.turn,
          adaptiveBudget: options.adaptiveBudget,
        },
        "compact:code",
      );
    }
    if (mode === "log" || mode === "diff" || mode === "diagnostics") {
      return this.compactLog(
        raw,
        options.maxTokens,
        `compact:${mode}`,
        options.userId,
        options.sessionId,
        options.turn,
        options.adaptiveBudget,
      );
    }

    const trimmed = raw.trimStart();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        JSON.parse(raw);
        return this.foldJson(
          raw,
          options.maxTokens,
          "compact:json",
          options.userId,
          options.sessionId,
          options.turn,
          options.adaptiveBudget,
        );
      } catch (err: unknown) {
        this.recordDiagnostic(
          `compactAuto JSON heuristic skipped non-JSON payload: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
    return this.compactLog(
      raw,
      options.maxTokens,
      "compact:log",
      options.userId,
      options.sessionId,
      options.turn,
      options.adaptiveBudget,
    );
  }

  private record(
    command: string,
    result: OptimizeResult,
    userId?: string,
    sessionId?: string,
  ): void {
    const usdSaved = estimateUsdSaved(result.saved_tokens, this.policy.price_per_million_input_usd);
    this.metrics.record({
      timestamp: new Date().toISOString(),
      user_id:
        userId ?? process.env.CTXGUARD_USER ?? process.env.USER ?? process.env.USERNAME ?? "local",
      session_id: sessionId ?? "default",
      command,
      mode: result.mode,
      backend: result.backend ?? this.activeBackend,
      raw_tokens: result.raw_tokens,
      kept_tokens: result.kept_tokens,
      saved_tokens: result.saved_tokens,
      reduction_pct: result.reduction_pct,
      cache_hit: result.cache_hit,
      redactions_count: result.redactions_count ?? 0,
      estimated_usd_saved: usdSaved,
    });
  }

  close(): void {
    this.worker?.close();
  }
}
