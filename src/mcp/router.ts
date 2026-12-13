import { type ChildProcessByStdio, spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import type { CtxGuardEngine } from "../core/engine.js";
import { estimateTokens } from "../core/ts-fallback.js";
import { redactSecrets } from "../security/redact.js";
import { CTXGUARD_VERSION } from "../version.js";

export interface DownstreamServerConfig {
  name: string;
  command: string;
  args: string[];
  env?: Record<string, string>;
}

export interface RoutedToolDescriptor {
  server: string;
  name: string;
  description: string;
  inputSchema?: Record<string, unknown>;
  handler?: (args: Record<string, unknown>) => Promise<unknown> | unknown;
}

export interface ToolSearchMatch {
  server: string;
  tool: string;
  score: number;
  summary: string;
  required_args: string[];
}

function tokenizeIntent(text: string): Set<string> {
  return new Set(
    text
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((t) => t.length >= 2),
  );
}

interface PendingRpc {
  resolve: (val: string) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

class PooledStdioSession {
  private readonly child: ChildProcessByStdio<Writable, Readable, Readable>;
  private readonly pending = new Map<number, PendingRpc>();
  private nextId = 1;
  private lineBuf = "";
  private errText = "";
  private closed = false;
  private initPromise: Promise<void> | null = null;

  constructor(
    private readonly serverCfg: DownstreamServerConfig,
    private readonly onClosed: () => void,
    private readonly onDiagnostic?: (message: string) => void,
  ) {
    this.child = spawn(serverCfg.command, serverCfg.args, {
      env: { ...process.env, ...(serverCfg.env ?? {}) },
      stdio: ["pipe", "pipe", "pipe"],
    });

    this.child.stderr.on("data", (d) => {
      this.errText = `${this.errText}${d.toString()}`.slice(-2048);
    });

    this.child.stdout.on("data", (d) => {
      this.lineBuf += d.toString();
      let nlIdx = this.lineBuf.indexOf("\n");
      while (nlIdx !== -1) {
        const trimmed = this.lineBuf.slice(0, nlIdx).trim();
        this.lineBuf = this.lineBuf.slice(nlIdx + 1);
        nlIdx = this.lineBuf.indexOf("\n");
        if (!trimmed.startsWith("{")) continue;
        try {
          const msg = JSON.parse(trimmed) as { id?: number; result?: unknown; error?: unknown };
          if (typeof msg.id !== "number") continue;
          const entry = this.pending.get(msg.id);
          if (!entry) continue;
          clearTimeout(entry.timer);
          this.pending.delete(msg.id);
          if (msg.error) entry.resolve(JSON.stringify(msg.error));
          else entry.resolve(JSON.stringify(msg.result ?? {}, null, 2));
        } catch (err: unknown) {
          this.onDiagnostic?.(
            `Ignored malformed JSON-RPC line from '${this.serverCfg.name}': ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }
    });

    const failAll = (reason: string) => {
      if (this.closed) return;
      this.closed = true;
      this.onClosed();
      for (const [id, entry] of this.pending.entries()) {
        clearTimeout(entry.timer);
        entry.reject(new Error(reason));
        this.pending.delete(id);
      }
    };

    this.child.stdin.on("error", (err) => {
      failAll(`Broken stdin pipe to '${this.serverCfg.name}': ${err.message} ${this.errText}`);
    });
    this.child.on("error", (err) => {
      failAll(`Failed launching '${this.serverCfg.name}': ${err.message} ${this.errText}`);
    });
    this.child.on("close", (code, signal) => {
      failAll(
        `Downstream MCP server '${this.serverCfg.name}' exited prematurely (code=${code ?? "null"}, signal=${signal ?? "none"}): ${this.errText.trim()}`,
      );
    });
  }

  get isAlive(): boolean {
    return !this.closed && !this.child.killed;
  }

  private sendRpc(
    method: string,
    params: Record<string, unknown>,
    timeoutMs = 15000,
  ): Promise<string> {
    if (this.closed) {
      return Promise.reject(new Error(`Downstream MCP server '${this.serverCfg.name}' is closed`));
    }
    return new Promise((resolve, reject) => {
      const id = this.nextId;
      this.nextId += 1;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Downstream MCP server '${this.serverCfg.name}' timed out`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try {
        this.child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  async ensureInitialized(): Promise<void> {
    if (!this.initPromise) {
      this.initPromise = this.sendRpc("initialize", {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "ctxguard-router", version: CTXGUARD_VERSION },
      }).then(() => {
        try {
          if (!this.closed) {
            this.child.stdin.write(
              `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`,
            );
          }
        } catch (err: unknown) {
          this.onDiagnostic?.(
            `Failed sending notifications/initialized to '${this.serverCfg.name}': ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      });
    }
    return this.initPromise;
  }

  async callTool(toolName: string, args: Record<string, unknown>): Promise<string> {
    await this.ensureInitialized();
    return this.sendRpc("tools/call", { name: toolName, arguments: args });
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(new Error(`Downstream MCP server '${this.serverCfg.name}' stopped`));
      this.pending.delete(id);
    }
    if (!this.child.killed) {
      this.child.kill();
    }
  }
}

/**
 * Phase 6 MCP Meta-Tool Schema Router ("Lazy Schema Proxy").
 * Aggregates downstream MCP tools behind 2 pinned meta-tools (`ctx_find_tool` + `ctx_invoke_tool`)
 * and pools persistent downstream stdio connections so agents avoid repeated cold spawns.
 */
export class McpMetaRouter {
  private readonly servers = new Map<string, DownstreamServerConfig>();
  private readonly tools = new Map<string, RoutedToolDescriptor>();
  private readonly stdioPool = new Map<string, PooledStdioSession>();
  public readonly diagnostics: string[] = [];

  constructor(private readonly engine?: CtxGuardEngine) {}

  private recordDiagnostic(message: string): void {
    this.diagnostics.push(message);
    if (this.diagnostics.length > 50) {
      this.diagnostics.shift();
    }
    if (process.env.CTXGUARD_DEBUG === "1") {
      process.stderr.write(`[ctxguard:router] ${message}\n`);
    }
  }

  get pooledSessionCount(): number {
    return Array.from(this.stdioPool.values()).filter((s) => s.isAlive).length;
  }

  async close(): Promise<void> {
    const sessions = Array.from(this.stdioPool.values());
    this.stdioPool.clear();
    await Promise.all(sessions.map((s) => s.close()));
  }

  registerServer(config: DownstreamServerConfig): void {
    this.servers.set(config.name, config);
  }

  registerTool(tool: RoutedToolDescriptor): void {
    this.tools.set(`${tool.server}::${tool.name}`, tool);
  }

  get registeredCount(): number {
    return this.tools.size;
  }

  loadFromMcpJson(workspaceDir: string): number {
    const cfgPath = path.join(workspaceDir, ".mcp.json");
    if (!fs.existsSync(cfgPath)) return 0;
    try {
      const parsed = JSON.parse(fs.readFileSync(cfgPath, "utf-8")) as {
        mcpServers?: Record<
          string,
          { command?: string; args?: string[]; env?: Record<string, string> }
        >;
      };
      let count = 0;
      for (const [name, srv] of Object.entries(parsed.mcpServers ?? {})) {
        if (name === "ctxguard" || !srv.command) continue;
        this.registerServer({
          name,
          command: srv.command,
          args: Array.isArray(srv.args) ? srv.args : [],
          env: srv.env,
        });
        count += 1;
      }
      return count;
    } catch (err: unknown) {
      this.recordDiagnostic(
        `Failed parsing '${cfgPath}': ${err instanceof Error ? err.message : String(err)}`,
      );
      return 0;
    }
  }

  /**
   * Computes exact vs lazy-routed schema token overhead to prove schema savings.
   */
  measureSchemaSavings(): {
    unrouted_schema_tokens: number;
    routed_meta_tokens: number;
    saved_tokens: number;
    reduction_pct: number;
  } {
    const fullSchemas = Array.from(this.tools.values()).map((t) => ({
      name: `${t.server}__${t.name}`,
      description: t.description,
      inputSchema: t.inputSchema ?? { type: "object", properties: {} },
    }));
    const unroutedTokens = estimateTokens(JSON.stringify(fullSchemas));
    const routedMetaTokens = estimateTokens(
      JSON.stringify([
        {
          name: "ctx_find_tool",
          description: "Search downstream MCP tools by natural-language intent.",
          inputSchema: {
            type: "object",
            properties: { intent: { type: "string" }, limit: { type: "number" } },
          },
        },
        {
          name: "ctx_invoke_tool",
          description: "Invoke a discovered downstream MCP tool safely through policy/redaction.",
          inputSchema: {
            type: "object",
            properties: {
              server: { type: "string" },
              tool: { type: "string" },
              args: { type: "object" },
            },
          },
        },
      ]),
    );
    const saved = Math.max(0, unroutedTokens - routedMetaTokens);
    const pct = unroutedTokens === 0 ? 0 : Math.round((saved / unroutedTokens) * 1000) / 10;
    return {
      unrouted_schema_tokens: unroutedTokens,
      routed_meta_tokens: routedMetaTokens,
      saved_tokens: saved,
      reduction_pct: pct,
    };
  }

  /**
   * Finds top matching downstream tools by keyword/schema relevance without dumping full schemas.
   */
  findTools(intent: string, limit = 5): ToolSearchMatch[] {
    const queryTokens = tokenizeIntent(intent);
    const scored: ToolSearchMatch[] = [];

    for (const tool of this.tools.values()) {
      const schemaProps =
        tool.inputSchema && typeof tool.inputSchema.properties === "object"
          ? Object.keys(tool.inputSchema.properties as Record<string, unknown>)
          : [];
      const required = Array.isArray(tool.inputSchema?.required)
        ? tool.inputSchema.required.map(String)
        : [];
      const haystackTokens = tokenizeIntent(
        `${tool.server} ${tool.name} ${tool.description} ${schemaProps.join(" ")}`,
      );

      let overlap = 0;
      for (const qt of queryTokens) {
        if (haystackTokens.has(qt)) overlap += 2;
        else {
          for (const ht of haystackTokens) {
            if (ht.includes(qt) || qt.includes(ht)) {
              overlap += 1;
              break;
            }
          }
        }
      }

      if (queryTokens.size === 0 || overlap > 0) {
        scored.push({
          server: tool.server,
          tool: tool.name,
          score: overlap,
          summary: tool.description.slice(0, 140),
          required_args: required.length > 0 ? required : schemaProps.slice(0, 5),
        });
      }
    }

    return scored.sort((a, b) => b.score - a.score || a.tool.localeCompare(b.tool)).slice(0, limit);
  }

  /**
   * Invokes a registered inline handler or configured stdio downstream MCP server,
   * redacting args/results and compacting oversized outputs through CtxGuardEngine.
   */
  async invokeTool(input: {
    server: string;
    tool: string;
    args?: Record<string, unknown>;
    sessionId?: string;
    maxTokens?: number;
  }): Promise<{ ok: boolean; output: string; raw_tokens: number; kept_tokens: number }> {
    const key = `${input.server}::${input.tool}`;
    const safeArgsRaw = redactSecrets(JSON.stringify(input.args ?? {}));
    const safeArgs = JSON.parse(safeArgsRaw.text) as Record<string, unknown>;

    const registered = this.tools.get(key);
    const serverCfg = this.servers.get(input.server);
    let rawResult: string;

    if (registered?.handler) {
      const val = await registered.handler(safeArgs);
      rawResult = typeof val === "string" ? val : JSON.stringify(val, null, 2);
    } else if (serverCfg) {
      rawResult = await this.callStdioMcpServer(serverCfg, input.tool, safeArgs);
    } else {
      return {
        ok: false,
        output: `[ctxguard router] Unknown MCP tool '${input.server}:${input.tool}'`,
        raw_tokens: 0,
        kept_tokens: 0,
      };
    }

    if (this.engine) {
      const compacted = await this.engine.compactAuto(rawResult, {
        maxTokens: input.maxTokens ?? 1500,
        sessionId: input.sessionId ?? "mcp-router",
      });
      this.engine.recordAudit({
        session_id: input.sessionId ?? "mcp-router",
        action: "mcp:route_invoke",
        target: `${input.server}:${input.tool}`,
        decision: "allow",
        redactions_count: safeArgsRaw.redactions_count + (compacted.redactions_count ?? 0),
        raw_tokens: compacted.raw_tokens,
        kept_tokens: compacted.kept_tokens,
      });
      return {
        ok: true,
        output: compacted.output,
        raw_tokens: compacted.raw_tokens,
        kept_tokens: compacted.kept_tokens,
      };
    }

    const tok = estimateTokens(rawResult);
    return { ok: true, output: rawResult, raw_tokens: tok, kept_tokens: tok };
  }

  private async callStdioMcpServer(
    serverCfg: DownstreamServerConfig,
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<string> {
    const poolKey = `${serverCfg.name}::${serverCfg.command}::${JSON.stringify(serverCfg.args)}`;
    let session = this.stdioPool.get(poolKey);
    if (!session || !session.isAlive) {
      session = new PooledStdioSession(
        serverCfg,
        () => {
          if (this.stdioPool.get(poolKey) === session) {
            this.stdioPool.delete(poolKey);
          }
        },
        (msg) => this.recordDiagnostic(msg),
      );
      this.stdioPool.set(poolKey, session);
    }
    return session.callTool(toolName, args);
  }
}
