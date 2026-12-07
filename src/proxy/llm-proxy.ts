import http from "node:http";
import type { AddressInfo } from "node:net";
import { CtxGuardEngine } from "../core/engine.js";
import { compactLogText, estimateTokens, foldJsonText } from "../core/ts-fallback.js";
import { redactSecrets } from "../security/redact.js";
import { estimateUsdSaved } from "../telemetry/metrics.js";
import { exportOtlpMetrics, formatPrometheusMetrics } from "../telemetry/otel.js";

export interface PrefixAlignStats {
  raw_tokens: number;
  kept_tokens: number;
  saved_tokens: number;
  redactions_count: number;
  redacted_types: string[];
  breakpoints_injected: number;
  tools_sorted: number;
  folded_blocks: number;
}

export interface AlignedPayloadResult {
  body: Record<string, unknown>;
  stats: PrefixAlignStats;
}

const FOLD_THRESHOLD_CHARS = 4500;

function foldOversizedText(raw: string, maxTokens = 900): string {
  const trimmed = raw.trimStart();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      JSON.parse(raw);
      return foldJsonText(raw, maxTokens).output;
    } catch {
      // Fall through to log compaction.
    }
  }
  return compactLogText(raw, maxTokens).output;
}

function getToolSortKey(tool: unknown): string {
  if (!tool || typeof tool !== "object") return "";
  const rec = tool as Record<string, unknown>;
  if (typeof rec.name === "string") return rec.name;
  const fn = rec.function;
  if (fn && typeof fn === "object" && typeof (fn as Record<string, unknown>).name === "string") {
    return String((fn as Record<string, unknown>).name);
  }
  return JSON.stringify(rec);
}

function processTextWithSecurity(
  text: string,
  enableRedact: boolean,
  foldOversized: boolean,
  counters: { redactions: number; types: Set<string>; folded: number },
): string {
  let current = text;
  if (enableRedact) {
    const rep = redactSecrets(current);
    counters.redactions += rep.redactions_count;
    for (const t of rep.redacted_types) counters.types.add(t);
    current = rep.text;
  }
  if (foldOversized && current.length > FOLD_THRESHOLD_CHARS) {
    current = foldOversizedText(current);
    counters.folded += 1;
  }
  return current;
}

/**
 * Deterministically aligns LLM request payloads for maximum KV prompt-cache hit rates:
 * 1. Sorts tool definitions deterministically by name so dynamic ordering never busts KV caches.
 * 2. Injects `cache_control: { type: "ephemeral" }` breakpoints on static system & tool prefixes.
 * 3. Redacts secrets before ingestion and folds oversized tool_result blocks.
 */
export function alignPromptPayload(
  inputBody: Record<string, unknown>,
  options: { prefixAlignment?: boolean; redactSecrets?: boolean } = {},
): AlignedPayloadResult {
  const prefixAlignment = options.prefixAlignment ?? true;
  const enableRedact = options.redactSecrets ?? true;
  const rawSerialized = JSON.stringify(inputBody);
  const rawTokens = estimateTokens(rawSerialized);

  const cloned = structuredClone(inputBody);
  const counters = { redactions: 0, types: new Set<string>(), folded: 0 };
  let breakpointsInjected = 0;
  let toolsSorted = 0;

  // 1. Align `tools` deterministically and add cache breakpoint on the final tool schema.
  if (Array.isArray(cloned.tools) && cloned.tools.length > 0) {
    toolsSorted = cloned.tools.length;
    if (prefixAlignment) {
      cloned.tools.sort((a, b) => getToolSortKey(a).localeCompare(getToolSortKey(b)));
      const lastIdx = cloned.tools.length - 1;
      const lastTool = cloned.tools[lastIdx];
      if (lastTool && typeof lastTool === "object") {
        const rec = lastTool as Record<string, unknown>;
        if (!rec.cache_control && "input_schema" in rec) {
          rec.cache_control = { type: "ephemeral" };
          breakpointsInjected += 1;
        }
      }
    }
  }

  // 2. Align Anthropic `system` string/blocks and inject ephemeral cache breakpoint.
  if (typeof cloned.system === "string") {
    const cleanSystem = processTextWithSecurity(cloned.system, enableRedact, false, counters);
    if (prefixAlignment && cleanSystem.length >= 256) {
      cloned.system = [
        {
          type: "text",
          text: cleanSystem,
          cache_control: { type: "ephemeral" },
        },
      ];
      breakpointsInjected += 1;
    } else {
      cloned.system = cleanSystem;
    }
  } else if (Array.isArray(cloned.system) && cloned.system.length > 0) {
    cloned.system = cloned.system.map((block, idx) => {
      if (block && typeof block === "object") {
        const rec = block as Record<string, unknown>;
        if (typeof rec.text === "string") {
          rec.text = processTextWithSecurity(rec.text, enableRedact, false, counters);
        }
        if (
          prefixAlignment &&
          idx === (cloned.system as unknown[]).length - 1 &&
          !rec.cache_control
        ) {
          rec.cache_control = { type: "ephemeral" };
          breakpointsInjected += 1;
        }
        return rec;
      }
      return block;
    });
  }

  // 3. Redact secrets and fold oversized tool_result/tool messages across `messages`.
  if (Array.isArray(cloned.messages)) {
    cloned.messages = cloned.messages.map((msg) => {
      if (!msg || typeof msg !== "object") return msg;
      const msgRec = msg as Record<string, unknown>;
      const isToolRole = msgRec.role === "tool";

      if (typeof msgRec.content === "string") {
        msgRec.content = processTextWithSecurity(
          msgRec.content,
          enableRedact,
          isToolRole,
          counters,
        );
      } else if (Array.isArray(msgRec.content)) {
        msgRec.content = msgRec.content.map((part) => {
          if (!part || typeof part !== "object") return part;
          const partRec = part as Record<string, unknown>;
          const isToolResult = partRec.type === "tool_result";
          if (typeof partRec.content === "string") {
            partRec.content = processTextWithSecurity(
              partRec.content,
              enableRedact,
              isToolResult,
              counters,
            );
          }
          if (typeof partRec.text === "string") {
            partRec.text = processTextWithSecurity(
              partRec.text,
              enableRedact,
              isToolResult,
              counters,
            );
          }
          return partRec;
        });
      }
      return msgRec;
    });
  }

  const keptSerialized = JSON.stringify(cloned);
  const keptTokens = estimateTokens(keptSerialized);
  const savedTokens = Math.max(0, rawTokens - keptTokens);

  return {
    body: cloned,
    stats: {
      raw_tokens: rawTokens,
      kept_tokens: keptTokens,
      saved_tokens: savedTokens,
      redactions_count: counters.redactions,
      redacted_types: Array.from(counters.types).sort(),
      breakpoints_injected: breakpointsInjected,
      tools_sorted: toolsSorted,
      folded_blocks: counters.folded,
    },
  };
}

export function renderDashboardHtml(engine: CtxGuardEngine): string {
  const summary = engine.metrics.summarize(20);
  const audit = engine.audit.verify();
  const auditBadge = audit.valid
    ? `<span class="badge ok">HMAC Chain Valid (${audit.total_entries} entries)</span>`
    : `<span class="badge err">HMAC Chain Broken (#${audit.broken_seq ?? "?"})</span>`;

  const userRows = summary.by_user
    .map(
      (u) => `
      <tr>
        <td><code>${escapeHtml(u.user_id)}</code></td>
        <td>${u.events}</td>
        <td>${u.raw_tokens.toLocaleString()}</td>
        <td>${u.kept_tokens.toLocaleString()}</td>
        <td><strong>${u.saved_tokens.toLocaleString()}</strong></td>
        <td>$${u.estimated_usd_saved.toFixed(4)}</td>
      </tr>`,
    )
    .join("");

  const recentRows = summary.recent
    .slice(-10)
    .reverse()
    .map(
      (ev) => `
      <tr>
        <td>${escapeHtml(ev.timestamp.slice(11, 19))}</td>
        <td><code>${escapeHtml(ev.user_id ?? "local")}</code></td>
        <td><code>${escapeHtml(ev.command)}</code></td>
        <td>${escapeHtml(ev.mode)}</td>
        <td>${ev.raw_tokens} &rarr; ${ev.kept_tokens}</td>
        <td>${ev.reduction_pct}%</td>
        <td>${ev.redactions_count ?? 0}</td>
      </tr>`,
    )
    .join("");

  const keptRatio =
    summary.total_raw_tokens > 0
      ? Math.max(2, Math.round((summary.total_kept_tokens / summary.total_raw_tokens) * 100))
      : 0;
  const savedRatio = summary.total_raw_tokens > 0 ? 100 - keptRatio : 0;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ctxguard Telemetry Dashboard</title>
  <style>
    :root { color-scheme: dark; --bg: #0b0f17; --card: #121826; --border: #232d42; --text: #e6edf7; --muted: #93a3bc; --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b; --err: #ef4444; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 24px; }
    h1 { margin: 0; font-size: 1.5rem; letter-spacing: -0.02em; }
    .sub { color: var(--muted); font-size: 0.9rem; margin-top: 4px; }
    .badge { padding: 6px 12px; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }
    .badge.ok { background: rgba(34, 197, 94, 0.15); color: var(--ok); border: 1px solid rgba(34, 197, 94, 0.35); }
    .badge.err { background: rgba(239, 68, 68, 0.15); color: var(--err); border: 1px solid rgba(239, 68, 68, 0.35); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 16px; margin-bottom: 24px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
    .label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }
    .val { font-size: 1.65rem; font-weight: 700; margin-top: 6px; }
    .bar-wrap { height: 18px; background: #1c2538; border-radius: 999px; overflow: hidden; display: flex; margin-top: 12px; }
    .bar-kept { background: var(--accent); height: 100%; }
    .bar-saved { background: var(--ok); height: 100%; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 0.88rem; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; }
    .two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; margin-top: 24px; }
    a { color: var(--accent); text-decoration: none; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>ctxguard Context Optimization &amp; Cache Telemetry</h1>
      <div class="sub">Backend: <code>${engine.activeBackend}</code> &bull; Endpoints: <a href="/api/stats">/api/stats</a> &bull; <a href="/metrics">/metrics</a></div>
    </div>
    ${auditBadge}
  </header>

  <section class="grid">
    <div class="card"><div class="label">Overall Reduction</div><div class="val">${summary.overall_reduction_pct}%</div></div>
    <div class="card"><div class="label">Tokens Saved</div><div class="val">${summary.total_saved_tokens.toLocaleString()}</div></div>
    <div class="card"><div class="label">Estimated USD Saved</div><div class="val">$${summary.estimated_usd_saved.toFixed(4)}</div></div>
    <div class="card"><div class="label">Cache Hits</div><div class="val">${summary.cache_hits}</div></div>
    <div class="card"><div class="label">Secrets Redacted</div><div class="val">${summary.total_redactions}</div></div>
  </section>

  <section class="card">
    <div class="label">Token Footprint: Kept (${keptRatio}%) vs Saved (${savedRatio}%)</div>
    <div class="bar-wrap" title="Kept vs Saved">
      <div class="bar-kept" style="width:${keptRatio}%"></div>
      <div class="bar-saved" style="width:${savedRatio}%"></div>
    </div>
  </section>

  <div class="two-col">
    <section class="card">
      <div class="label">Multi-User Breakdown</div>
      <table>
        <thead><tr><th>User</th><th>Events</th><th>Raw</th><th>Kept</th><th>Saved</th><th>USD Saved</th></tr></thead>
        <tbody>${userRows || '<tr><td colspan="6">No events recorded yet.</td></tr>'}</tbody>
      </table>
    </section>

    <section class="card">
      <div class="label">Recent Optimization Events</div>
      <table>
        <thead><tr><th>Time</th><th>User</th><th>Command</th><th>Mode</th><th>Tokens</th><th>Saved</th><th>Redacted</th></tr></thead>
        <tbody>${recentRows || '<tr><td colspan="7">No events recorded yet.</td></tr>'}</tbody>
      </table>
    </section>
  </div>
</body>
</html>`;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export interface LlmProxyOptions {
  port?: number;
  host?: string;
  upstreamUrl?: string;
  workspaceDir?: string;
  engine?: CtxGuardEngine;
  dryRun?: boolean;
}

export interface RunningProxy {
  server: http.Server;
  url: string;
  port: number;
  close: () => Promise<void>;
}

async function readRequestBody(req: http.IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf-8");
}

/**
 * Starts the Phase 2 HTTP LLM Reverse Proxy + Live Telemetry Dashboard.
 */
export async function startLlmProxy(options: LlmProxyOptions = {}): Promise<RunningProxy> {
  const engine = options.engine ?? new CtxGuardEngine(options.workspaceDir ?? process.cwd());
  const upstreamBase = (
    options.upstreamUrl ??
    process.env.CTXGUARD_UPSTREAM_URL ??
    "https://api.anthropic.com"
  ).replace(/\/+$/, "");

  const server = http.createServer(async (req, res) => {
    const reqUrl = req.url ?? "/";

    if (req.method === "GET" && reqUrl === "/healthz") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          backend: engine.activeBackend,
          prefix_alignment: engine.policy.prefix_alignment,
          redact_secrets: engine.policy.redact_secrets,
        }),
      );
      return;
    }

    if (req.method === "GET" && reqUrl === "/metrics") {
      const summary = engine.metrics.summarize(50);
      res.writeHead(200, { "content-type": "text/plain; version=0.0.4; charset=utf-8" });
      res.end(formatPrometheusMetrics(summary));
      return;
    }

    if (req.method === "GET" && reqUrl === "/api/stats") {
      const summary = engine.metrics.summarize(50);
      const audit = engine.audit.verify();
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ...summary, audit }, null, 2));
      return;
    }

    if (req.method === "GET" && (reqUrl === "/dashboard" || reqUrl === "/")) {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(renderDashboardHtml(engine));
      return;
    }

    const rawBody = await readRequestBody(req);
    const userIdHeader = req.headers["x-ctxguard-user"] ?? req.headers["x-user-id"];
    const userId =
      typeof userIdHeader === "string" && userIdHeader.trim()
        ? userIdHeader.trim()
        : (process.env.CTXGUARD_USER ?? "proxy-client");

    let outboundBody = rawBody;
    let alignStats: PrefixAlignStats | null = null;

    if (req.method === "POST" && rawBody.trim().startsWith("{")) {
      try {
        const parsed = JSON.parse(rawBody) as Record<string, unknown>;
        const aligned = alignPromptPayload(parsed, {
          prefixAlignment: engine.policy.prefix_alignment,
          redactSecrets: engine.policy.redact_secrets,
        });
        outboundBody = JSON.stringify(aligned.body);
        alignStats = aligned.stats;

        const saved = aligned.stats.saved_tokens;
        const pct =
          aligned.stats.raw_tokens === 0
            ? 0
            : Math.round((saved / aligned.stats.raw_tokens) * 1000) / 10;

        engine.metrics.record({
          timestamp: new Date().toISOString(),
          user_id: userId,
          command: `proxy:${reqUrl}`,
          mode: aligned.stats.breakpoints_injected > 0 ? "prefix_align" : "proxy_pass",
          backend: engine.activeBackend,
          raw_tokens: aligned.stats.raw_tokens,
          kept_tokens: aligned.stats.kept_tokens,
          saved_tokens: saved,
          reduction_pct: pct,
          cache_hit: aligned.stats.breakpoints_injected > 0,
          redactions_count: aligned.stats.redactions_count,
          estimated_usd_saved: estimateUsdSaved(saved, engine.policy.price_per_million_input_usd),
        });

        engine.audit.append({
          actor: userId,
          action: "proxy_request",
          target: reqUrl,
          decision: "allow",
          redactions_count: aligned.stats.redactions_count,
          raw_tokens: aligned.stats.raw_tokens,
          kept_tokens: aligned.stats.kept_tokens,
        });

        if (engine.policy.otel_endpoint) {
          void exportOtlpMetrics(engine.policy.otel_endpoint, engine.metrics.summarize(20));
        }
      } catch {
        // Non-JSON payload passes through unchanged.
      }
    }

    if (options.dryRun) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          dry_run: true,
          stats: alignStats,
          payload: outboundBody.startsWith("{") ? JSON.parse(outboundBody) : outboundBody,
        }),
      );
      return;
    }

    const forwardHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      const lower = k.toLowerCase();
      if (lower === "host" || lower === "content-length" || lower === "connection") continue;
      if (typeof v === "string") forwardHeaders[k] = v;
      else if (Array.isArray(v)) forwardHeaders[k] = v.join(", ");
    }

    try {
      const upstreamRes = await fetch(`${upstreamBase}${reqUrl}`, {
        method: req.method ?? "POST",
        headers: forwardHeaders,
        body: req.method === "GET" || req.method === "HEAD" ? undefined : outboundBody,
      });

      const responseHeaders: Record<string, string> = {};
      upstreamRes.headers.forEach((value, key) => {
        if (key.toLowerCase() !== "transfer-encoding") {
          responseHeaders[key] = value;
        }
      });
      if (alignStats) {
        responseHeaders["x-ctxguard-saved-tokens"] = String(alignStats.saved_tokens);
        responseHeaders["x-ctxguard-redactions"] = String(alignStats.redactions_count);
      }

      const buf = Buffer.from(await upstreamRes.arrayBuffer());
      res.writeHead(upstreamRes.status, responseHeaders);
      res.end(buf);
    } catch (err) {
      res.writeHead(502, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: `Upstream proxy error: ${(err as Error).message}` }));
    }
  });

  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 4870;
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => resolve());
  });

  const bound = server.address() as AddressInfo;
  const actualPort = bound.port;
  return {
    server,
    port: actualPort,
    url: `http://${host}:${actualPort}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
