import { type ChildProcessByStdio, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import type { Readable, Writable } from "node:stream";
import { HmacAuditLedger } from "../security/audit.js";
import {
  type CtxGuardPolicy,
  type PolicyDecision,
  evaluateCommandPolicy,
  evaluatePathPolicy,
  loadWorkspacePolicy,
} from "../security/policy.js";
import { SavingsMetricsStore, estimateUsdSaved } from "../telemetry/metrics.js";
import type { CompactOptions, OptimizeResult, ReadFileOptions } from "../types.js";
import { FallbackEngine } from "./ts-fallback.js";

interface PendingCall {
  resolve: (res: OptimizeResult) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

/**
 * Resolves the compiled `ctxguard-core` Rust binary when present.
 */
export function findRustCoreBinary(cwd = process.cwd()): string | null {
  const exe = process.platform === "win32" ? "ctxguard-core.exe" : "ctxguard-core";
  const envBin = process.env.CTXGUARD_CORE_BIN;
  if (envBin && fs.existsSync(envBin)) return envBin;

  const candidates = [
    path.join(cwd, "target", "release", exe),
    path.join(cwd, "target", "debug", exe),
    path.join(os.homedir(), ".ctxguard", "bin", exe),
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

type WorkerProc = ChildProcessByStdio<Writable, Readable, null>;

class RustRpcWorker {
  private proc: WorkerProc | null = null;
  private reqId = 1;
  private readonly pending = new Map<number, PendingCall>();

  constructor(private readonly binPath: string) {}

  private ensureStarted(): WorkerProc {
    if (this.proc && !this.proc.killed) {
      return this.proc;
    }

    const child = spawn(this.binPath, [], {
      stdio: ["pipe", "pipe", "ignore"],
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

        if (msg.ok && msg.result) {
          entry.resolve({ ...msg.result, backend: "rust" });
        } else {
          entry.reject(new Error(msg.error ?? "ctxguard-core error"));
        }
      } catch {
        // Ignore non-JSON lines cleanly.
      }
    });

    child.on("exit", () => {
      for (const [id, entry] of this.pending.entries()) {
        clearTimeout(entry.timer);
        entry.reject(new Error("ctxguard-core worker exited"));
        this.pending.delete(id);
      }
      this.proc = null;
    });

    this.proc = child;
    return child;
  }

  call(payload: Record<string, unknown>, timeoutMs = 4000): Promise<OptimizeResult> {
    return new Promise((resolve, reject) => {
      const child = this.ensureStarted();
      const id = this.reqId;
      this.reqId += 1;

      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error("ctxguard-core RPC timeout"));
      }, timeoutMs);

      this.pending.set(id, { resolve, reject, timer });
      child.stdin.write(`${JSON.stringify({ id, ...payload })}\n`);
    });
  }

  close(): void {
    if (this.proc && !this.proc.killed) {
      this.proc.kill();
      this.proc = null;
    }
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
  public policy: CtxGuardPolicy;

  constructor(
    private readonly workspaceDir = process.cwd(),
    disableRust = false,
  ) {
    const bin = disableRust ? null : findRustCoreBinary(workspaceDir);
    this.worker = bin ? new RustRpcWorker(bin) : null;
    this.metrics = new SavingsMetricsStore(workspaceDir);
    this.audit = new HmacAuditLedger(workspaceDir);
    this.policy = loadWorkspacePolicy(workspaceDir);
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

  recordAudit(input: {
    actor?: string;
    session_id?: string;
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
        });
      } catch {
        result = this.fallback.readFile(filePath, content, options);
      }
    } else {
      result = this.fallback.readFile(filePath, content, options);
    }

    this.record(recordCommand, result, options.userId);
    return result;
  }

  async compactLog(
    raw: string,
    maxTokens?: number,
    recordCommand = "log",
    userId?: string,
  ): Promise<OptimizeResult> {
    let result: OptimizeResult;
    if (this.worker) {
      try {
        result = await this.worker.call({
          op: "compact_log",
          raw,
          max_tokens: maxTokens ?? null,
        });
      } catch {
        result = this.fallback.compactLog(raw, maxTokens);
      }
    } else {
      result = this.fallback.compactLog(raw, maxTokens);
    }

    this.record(recordCommand, result, userId);
    return result;
  }

  async foldJson(
    raw: string,
    maxTokens?: number,
    recordCommand = "json",
    userId?: string,
  ): Promise<OptimizeResult> {
    let result: OptimizeResult;
    if (this.worker) {
      try {
        result = await this.worker.call({
          op: "fold_json",
          raw,
          max_tokens: maxTokens ?? null,
        });
      } catch {
        result = this.fallback.foldJson(raw, maxTokens);
      }
    } else {
      result = this.fallback.foldJson(raw, maxTokens);
    }

    this.record(recordCommand, result, userId);
    return result;
  }

  async compactAuto(raw: string, options: CompactOptions = {}): Promise<OptimizeResult> {
    const mode = options.mode ?? "auto";
    if (mode === "json") {
      return this.foldJson(raw, options.maxTokens, "compact:json", options.userId);
    }
    if (mode === "code") {
      return this.readFile(
        options.filenameHint ?? "snippet.ts",
        raw,
        { maxTokens: options.maxTokens, userId: options.userId },
        "compact:code",
      );
    }
    if (mode === "log") {
      return this.compactLog(raw, options.maxTokens, "compact:log", options.userId);
    }

    const trimmed = raw.trimStart();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        JSON.parse(raw);
        return this.foldJson(raw, options.maxTokens, "compact:json", options.userId);
      } catch {
        // Fall through to log compaction.
      }
    }
    return this.compactLog(raw, options.maxTokens, "compact:log", options.userId);
  }

  private record(command: string, result: OptimizeResult, userId?: string): void {
    const usdSaved = estimateUsdSaved(result.saved_tokens, this.policy.price_per_million_input_usd);
    this.metrics.record({
      timestamp: new Date().toISOString(),
      user_id:
        userId ?? process.env.CTXGUARD_USER ?? process.env.USER ?? process.env.USERNAME ?? "local",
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
