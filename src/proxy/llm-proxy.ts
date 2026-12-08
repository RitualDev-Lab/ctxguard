import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { CtxGuardEngine } from "../core/engine.js";
import { compactLogText, estimateTokens, foldJsonText } from "../core/ts-fallback.js";
import { inspectAndSanitizePromptInjection } from "../security/dlp.js";
import { redactSecrets } from "../security/redact.js";
import { estimateUsdSaved } from "../telemetry/metrics.js";
import { exportOtlpMetrics, formatPrometheusMetrics } from "../telemetry/otel.js";
import type { SavingsEvent } from "../types.js";
import { applySlidingHistoryWindow } from "./history-window.js";
import {
  type CanonicalSessionState,
  type FallbackProviderTarget,
  buildCanonicalSessionState,
  isRetryableFailoverStatus,
  normalizeFailoverResponseBody,
  resolveCacheAwareRoute,
  translateCanonicalToProvider,
} from "./router.js";
import { type VisionGuardCounters, guardVisionContentPart } from "./vision-guard.js";

export interface PrefixAlignStats {
  raw_tokens: number;
  kept_tokens: number;
  saved_tokens: number;
  redactions_count: number;
  redacted_types: string[];
  breakpoints_injected: number;
  tools_sorted: number;
  folded_blocks: number;
  images_scanned: number;
  images_deduped: number;
  exif_bytes_stripped: number;
  oversized_images: number;
  tombstoned_blocks: number;
  history_tokens_reclaimed: number;
  firewall_triggers: number;
  zero_width_stripped: number;
  system_hash: string;
  tools_hash: string;
}

export interface AlignedPayloadResult {
  body: Record<string, unknown>;
  stats: PrefixAlignStats;
}

export interface ProviderUsageMetrics {
  input_tokens: number;
  output_tokens: number;
  cache_read_input_tokens: number;
  cache_creation_input_tokens: number;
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

function sha256Short(val: unknown): string {
  return crypto
    .createHash("sha256")
    .update(JSON.stringify(val ?? ""))
    .digest("hex")
    .slice(0, 16);
}

function processTextWithSecurity(
  text: string,
  enableRedact: boolean,
  isToolOutput: boolean,
  counters: {
    redactions: number;
    types: Set<string>;
    folded: number;
    firewallTriggers: number;
    zeroWidthStripped: number;
  },
): string {
  let current = text;
  if (enableRedact) {
    const rep = redactSecrets(current);
    counters.redactions += rep.redactions_count;
    for (const t of rep.redacted_types) counters.types.add(t);
    current = rep.text;
  }
  if (isToolOutput) {
    const fw = inspectAndSanitizePromptInjection(current);
    counters.zeroWidthStripped += fw.zero_width_stripped;
    if (fw.injection_detected) counters.firewallTriggers += 1;
    current = fw.text;
    if (current.length > FOLD_THRESHOLD_CHARS) {
      current = foldOversizedText(current);
      counters.folded += 1;
    }
  }
  return current;
}

/**
 * Extracts Anthropic or OpenAI usage counters from a parsed JSON chunk or non-streaming body.
 */
export function extractUsageFromPayload(
  obj: Record<string, unknown>,
  acc: ProviderUsageMetrics,
): void {
  const topUsage = obj.usage as Record<string, unknown> | undefined;
  const msgObj = obj.message as Record<string, unknown> | undefined;
  const msgUsage = msgObj?.usage as Record<string, unknown> | undefined;

  for (const u of [msgUsage, topUsage]) {
    if (!u || typeof u !== "object") continue;
    if (typeof u.input_tokens === "number") acc.input_tokens = u.input_tokens;
    if (typeof u.output_tokens === "number") acc.output_tokens = u.output_tokens;
    if (typeof u.cache_read_input_tokens === "number") {
      acc.cache_read_input_tokens = u.cache_read_input_tokens;
    }
    if (typeof u.cache_creation_input_tokens === "number") {
      acc.cache_creation_input_tokens = u.cache_creation_input_tokens;
    }

    // OpenAI streaming/response format
    if (typeof u.prompt_tokens === "number") acc.input_tokens = u.prompt_tokens;
    if (typeof u.completion_tokens === "number") acc.output_tokens = u.completion_tokens;
    const details = u.prompt_tokens_details as Record<string, unknown> | undefined;
    if (details && typeof details.cached_tokens === "number") {
      acc.cache_read_input_tokens = details.cached_tokens;
    }
  }
}

/**
 * Deterministically aligns LLM request payloads for maximum KV prompt-cache hit rates.
 */
export function alignPromptPayload(
  inputBody: Record<string, unknown>,
  options: {
    prefixAlignment?: boolean;
    redactSecrets?: boolean;
    seenImageHashes?: Map<string, number>;
    keepRecentMessages?: number;
  } = {},
): AlignedPayloadResult {
  const prefixAlignment = options.prefixAlignment ?? true;
  const enableRedact = options.redactSecrets ?? true;
  const seenImageHashes = options.seenImageHashes ?? new Map<string, number>();
  const rawSerialized = JSON.stringify(inputBody);
  const rawTokens = estimateTokens(rawSerialized);

  const cloned = structuredClone(inputBody);
  const counters = {
    redactions: 0,
    types: new Set<string>(),
    folded: 0,
    firewallTriggers: 0,
    zeroWidthStripped: 0,
  };
  const visionCounters: VisionGuardCounters = {
    images_scanned: 0,
    images_deduped: 0,
    exif_bytes_stripped: 0,
    oversized_images: 0,
  };
  let breakpointsInjected = 0;
  let toolsSorted = 0;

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

  let historyTombstoned = 0;
  let historyReclaimed = 0;
  if (Array.isArray(cloned.messages)) {
    const win = applySlidingHistoryWindow(cloned.messages, {
      keepRecent: options.keepRecentMessages ?? 6,
      injectBreakpoint: prefixAlignment,
    });
    historyTombstoned = win.tombstoned_blocks;
    historyReclaimed = win.history_tokens_reclaimed;
    breakpointsInjected += win.sliding_breakpoints_injected;

    cloned.messages = cloned.messages.map((msg, msgIdx) => {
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
          const guarded = guardVisionContentPart(
            part as Record<string, unknown>,
            msgIdx,
            seenImageHashes,
            visionCounters,
          );
          const isToolResult = guarded.type === "tool_result";
          if (typeof guarded.content === "string") {
            guarded.content = processTextWithSecurity(
              guarded.content,
              enableRedact,
              isToolResult,
              counters,
            );
          }
          if (typeof guarded.text === "string" && guarded.type !== "image" && !isToolResult) {
            guarded.text = processTextWithSecurity(guarded.text, enableRedact, false, counters);
          } else if (typeof guarded.text === "string" && isToolResult) {
            guarded.text = processTextWithSecurity(guarded.text, enableRedact, true, counters);
          }
          return guarded;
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
      images_scanned: visionCounters.images_scanned,
      images_deduped: visionCounters.images_deduped,
      exif_bytes_stripped: visionCounters.exif_bytes_stripped,
      oversized_images: visionCounters.oversized_images,
      tombstoned_blocks: historyTombstoned,
      history_tokens_reclaimed: historyReclaimed,
      firewall_triggers: counters.firewallTriggers,
      zero_width_stripped: counters.zeroWidthStripped,
      system_hash: sha256Short(cloned.system),
      tools_hash: sha256Short(cloned.tools),
    },
  };
}

interface PrefixFingerprint {
  system_hash: string;
  tools_hash: string;
  seen_turns: number;
}

function attributeCacheMiss(
  prev: PrefixFingerprint | undefined,
  current: PrefixAlignStats,
  usage: ProviderUsageMetrics,
): string | undefined {
  if (usage.cache_read_input_tokens > 0) return undefined;
  if (!prev || prev.seen_turns === 0) {
    return usage.cache_creation_input_tokens > 0 ? "first_turn_warmup" : undefined;
  }
  if (prev.system_hash !== current.system_hash) return "system_prompt_mutated";
  if (prev.tools_hash !== current.tools_hash) return "tools_schema_mutated";
  if (usage.input_tokens > 0 || usage.cache_creation_input_tokens > 0) {
    return "upstream_cache_miss";
  }
  return undefined;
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
        <td>${u.provider_cache_read_tokens.toLocaleString()}</td>
        <td>$${u.estimated_usd_saved.toFixed(4)}</td>
      </tr>`,
    )
    .join("");

  const recentRows = summary.recent
    .slice(-12)
    .reverse()
    .map(
      (ev) => `
      <tr>
        <td>${escapeHtml(ev.timestamp.slice(11, 19))}</td>
        <td><code>${escapeHtml(ev.user_id ?? "local")}</code></td>
        <td><code>${escapeHtml(ev.command)}</code></td>
        <td>${escapeHtml(ev.mode)}</td>
        <td>${ev.raw_tokens} &rarr; ${ev.kept_tokens}</td>
        <td>${ev.provider_cache_read_tokens ?? 0}</td>
        <td>${escapeHtml(ev.cache_miss_reason ?? (ev.cache_hit ? "cache_hit" : "-"))}</td>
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
  <title>ctxguard Live Telemetry Waterfall</title>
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
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 14px; margin-bottom: 20px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
    .label { color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.05em; }
    .val { font-size: 1.55rem; font-weight: 700; margin-top: 6px; }
    .bar-wrap { height: 18px; background: #1c2538; border-radius: 999px; overflow: hidden; display: flex; margin-top: 12px; }
    .bar-kept { background: var(--accent); height: 100%; }
    .bar-saved { background: var(--ok); height: 100%; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 0.86rem; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; }
    .two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(400px, 1fr)); gap: 16px; margin-top: 20px; }
    .sponsor-panel { margin-top: 24px; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; display: flex; flex-direction: column; gap: 12px; align-items: flex-start; }
    .sponsor-head { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; justify-content: space-between; width: 100%; }
    a { color: var(--accent); text-decoration: none; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>ctxguard Context Optimization &amp; Live SSE Waterfall</h1>
      <div class="sub">Backend: <code>${engine.activeBackend}</code> &bull; Live stream: <a href="/events">/events</a> &bull; <a href="/api/stats">/api/stats</a> &bull; <a href="/metrics">/metrics</a></div>
    </div>
    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
      <iframe src="https://github.com/sponsors/RitualDev-Lab/button" title="Sponsor RitualDev-Lab" height="32" width="114" style="border: 0; border-radius: 6px;"></iframe>
      ${auditBadge}
      <span id="sse-state" class="badge ok">SSE Live</span>
    </div>
  </header>

  <section class="grid">
    <div class="card"><div class="label">Overall Reduction</div><div class="val" id="m-pct">${summary.overall_reduction_pct}%</div></div>
    <div class="card"><div class="label">Tokens Saved</div><div class="val" id="m-saved">${summary.total_saved_tokens.toLocaleString()}</div></div>
    <div class="card"><div class="label">Estimated USD Saved</div><div class="val" id="m-usd">$${summary.estimated_usd_saved.toFixed(4)}</div></div>
    <div class="card"><div class="label">Provider Cache Read</div><div class="val" id="m-cr">${summary.provider_cache_read_tokens.toLocaleString()}</div></div>
    <div class="card"><div class="label">Provider Cache Hit %</div><div class="val" id="m-hit">${summary.cache_hit_ratio_pct}%</div></div>
    <div class="card"><div class="label">Secrets Redacted</div><div class="val" id="m-red">${summary.total_redactions}</div></div>
  </section>

  <section class="card">
    <div class="label">Token Footprint: Kept (${keptRatio}%) vs Saved (${savedRatio}%)</div>
    <div class="bar-wrap"><div class="bar-kept" style="width:${keptRatio}%"></div><div class="bar-saved" style="width:${savedRatio}%"></div></div>
  </section>

  <div class="two-col">
    <section class="card">
      <div class="label">Multi-User Breakdown</div>
      <table>
        <thead><tr><th>User</th><th>Events</th><th>Raw</th><th>Kept</th><th>Saved</th><th>Cache Read</th><th>USD Saved</th></tr></thead>
        <tbody>${userRows || '<tr><td colspan="7">No events recorded yet.</td></tr>'}</tbody>
      </table>
    </section>

    <section class="card">
      <div class="label">Live Turn Waterfall</div>
      <table>
        <thead><tr><th>Time</th><th>User</th><th>Command</th><th>Mode</th><th>Tokens</th><th>Cache Read</th><th>Attribution</th></tr></thead>
        <tbody id="waterfall-body">${recentRows || '<tr><td colspan="7">Waiting for turns...</td></tr>'}</tbody>
      </table>
    </section>
  </div>

  <section class="sponsor-panel">
    <div class="sponsor-head">
      <div>
        <div class="label">Support RitualDev-Lab Open-Source R&amp;D</div>
        <div class="sub">Zero paywalls &bull; <a href="https://checkout.dodopayments.com/buy/pdt_0NpjONGugY5QkrFDUaPva" target="_blank" rel="noopener noreferrer">Dodo Payments</a> &bull; <a href="https://ritualdev.in/donate" target="_blank" rel="noopener noreferrer">ritualdev.in/donate</a> &bull; <a href="https://github.com/sponsors/RitualDev-Lab" target="_blank" rel="noopener noreferrer">GitHub Sponsors</a></div>
      </div>
      <iframe src="https://github.com/sponsors/RitualDev-Lab/button" title="Sponsor RitualDev-Lab" height="32" width="114" style="border: 0; border-radius: 6px;"></iframe>
    </div>
    <iframe src="https://github.com/sponsors/RitualDev-Lab/card" title="Sponsor RitualDev-Lab" height="225" width="600" style="border: 0; max-width: 100%;"></iframe>
  </section>

  <script>
    if (window.EventSource) {
      const es = new EventSource('/events');
      const state = document.getElementById('sse-state');
      const tbody = document.getElementById('waterfall-body');
      es.onmessage = (e) => {
        try {
          const d = JSON.parse(e.data);
          if (d.summary) {
            document.getElementById('m-pct').textContent = d.summary.overall_reduction_pct + '%';
            document.getElementById('m-saved').textContent = Number(d.summary.total_saved_tokens).toLocaleString();
            document.getElementById('m-usd').textContent = '$' + Number(d.summary.estimated_usd_saved).toFixed(4);
            document.getElementById('m-cr').textContent = Number(d.summary.provider_cache_read_tokens || 0).toLocaleString();
            document.getElementById('m-hit').textContent = (d.summary.cache_hit_ratio_pct || 0) + '%';
            document.getElementById('m-red').textContent = d.summary.total_redactions;
          }
          if (d.event && tbody) {
            const ev = d.event;
            const tr = document.createElement('tr');
            const cells = [
              String(ev.timestamp || '').slice(11, 19),
              ev.user_id || 'local',
              ev.command || '',
              ev.mode || '',
              (ev.raw_tokens || 0) + ' -> ' + (ev.kept_tokens || 0),
              String(ev.provider_cache_read_tokens || 0),
              ev.cache_miss_reason || (ev.cache_hit ? 'cache_hit' : '-')
            ];
            for (const c of cells) {
              const td = document.createElement('td');
              td.textContent = c;
              tr.appendChild(td);
            }
            tbody.prepend(tr);
            while (tbody.children.length > 15) tbody.removeChild(tbody.lastChild);
          }
        } catch {}
      };
      es.onerror = () => { if (state) { state.textContent = 'Reconnecting...'; state.className = 'badge err'; } };
      es.onopen = () => { if (state) { state.textContent = 'SSE Live'; state.className = 'badge ok'; } };
    }
  </script>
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
  upstreamPool?: string[];
  fastUpstreamUrl?: string;
  fastModel?: string;
  fallbackProviders?: FallbackProviderTarget[];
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
 * Starts the Phase 2–4 Zero-Buffering SSE HTTP LLM Reverse Proxy + Live Telemetry Waterfall.
 */
export async function startLlmProxy(options: LlmProxyOptions = {}): Promise<RunningProxy> {
  const engine = options.engine ?? new CtxGuardEngine(options.workspaceDir ?? process.cwd());
  const upstreamBase = (
    options.upstreamUrl ??
    process.env.CTXGUARD_UPSTREAM_URL ??
    "https://api.anthropic.com"
  ).replace(/\/+$/, "");
  const primaryPool =
    options.upstreamPool && options.upstreamPool.length > 0
      ? options.upstreamPool
      : process.env.CTXGUARD_UPSTREAM_POOL
        ? process.env.CTXGUARD_UPSTREAM_POOL.split(",")
            .map((s) => s.trim())
            .filter(Boolean)
        : [upstreamBase];
  const fastUpstreamUrl = options.fastUpstreamUrl ?? process.env.CTXGUARD_FAST_UPSTREAM;
  const fastModel =
    options.fastModel ?? process.env.CTXGUARD_FAST_MODEL ?? "claude-3-5-haiku-latest";
  const fallbackProviders = options.fallbackProviders ?? [];

  const sseSubscribers = new Set<http.ServerResponse>();
  const sessionPrefixes = new Map<string, PrefixFingerprint>();
  const sessionImageHashes = new Map<string, Map<string, number>>();
  const canonicalStates = new Map<string, CanonicalSessionState>();

  const broadcastTurn = (event: SavingsEvent): void => {
    if (sseSubscribers.size === 0) return;
    const payload = JSON.stringify({ event, summary: engine.metrics.summarize(20) });
    for (const sub of sseSubscribers) {
      if (!sub.writableEnded) {
        sub.write(`data: ${payload}\n\n`);
      } else {
        sseSubscribers.delete(sub);
      }
    }
  };

  const server = http.createServer(async (req, res) => {
    const reqUrl = req.url ?? "/";

    if (req.method === "GET" && reqUrl === "/healthz") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          backend: engine.activeBackend,
          prefix_alignment: engine.policy.prefix_alignment,
          adaptive_budget: engine.policy.adaptive_budget,
          redact_secrets: engine.policy.redact_secrets,
          sse_streaming: true,
        }),
      );
      return;
    }

    if (req.method === "GET" && reqUrl === "/events") {
      res.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache, no-transform",
        connection: "keep-alive",
      });
      res.write(`data: ${JSON.stringify({ summary: engine.metrics.summarize(20) })}\n\n`);
      sseSubscribers.add(res);
      req.on("close", () => {
        sseSubscribers.delete(res);
      });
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
    const sessionHeader = req.headers["x-ctxguard-session"] ?? req.headers["x-session-id"];
    const userId =
      typeof userIdHeader === "string" && userIdHeader.trim()
        ? userIdHeader.trim()
        : (process.env.CTXGUARD_USER ?? "proxy-client");
    const sessionId =
      typeof sessionHeader === "string" && sessionHeader.trim() ? sessionHeader.trim() : userId;

    let outboundBody = rawBody;
    let alignStats: PrefixAlignStats | null = null;
    let prevFingerprint: PrefixFingerprint | undefined;
    let parsedBody: Record<string, unknown> | null = null;

    if (req.method === "POST" && rawBody.trim().startsWith("{")) {
      try {
        const parsed = JSON.parse(rawBody) as Record<string, unknown>;
        let imgMap = sessionImageHashes.get(sessionId);
        if (!imgMap) {
          imgMap = new Map<string, number>();
          sessionImageHashes.set(sessionId, imgMap);
        }
        const aligned = alignPromptPayload(parsed, {
          prefixAlignment: engine.policy.prefix_alignment,
          redactSecrets: engine.policy.redact_secrets,
          seenImageHashes: imgMap,
        });
        parsedBody = aligned.body;
        alignStats = aligned.stats;
        canonicalStates.set(sessionId, buildCanonicalSessionState(sessionId, parsedBody));
        prevFingerprint = sessionPrefixes.get(sessionId);
        sessionPrefixes.set(sessionId, {
          system_hash: aligned.stats.system_hash,
          tools_hash: aligned.stats.tools_hash,
          seen_turns: (prevFingerprint?.seen_turns ?? 0) + 1,
        });
      } catch {
        // Non-JSON payload passes through unchanged.
      }
    }

    const routeDecision = resolveCacheAwareRoute(sessionId, parsedBody, req.headers, {
      primaryPool,
      fastUpstreamUrl,
      fastModel,
    });
    if (parsedBody) {
      if (routeDecision.tier === "fast" && routeDecision.targetModel) {
        parsedBody.model = routeDecision.targetModel;
      }
      outboundBody = JSON.stringify(parsedBody);
    }

    const finalizeTurnTelemetry = (usage: ProviderUsageMetrics): SavingsEvent | null => {
      if (!alignStats) return null;
      const saved = alignStats.saved_tokens;
      const pct =
        alignStats.raw_tokens === 0 ? 0 : Math.round((saved / alignStats.raw_tokens) * 1000) / 10;
      const missReason = attributeCacheMiss(prevFingerprint, alignStats, usage);
      const cacheHit = usage.cache_read_input_tokens > 0 || alignStats.breakpoints_injected > 0;
      const usdSaved = estimateUsdSaved(saved, engine.policy.price_per_million_input_usd);

      const ev: SavingsEvent = {
        timestamp: new Date().toISOString(),
        user_id: userId,
        session_id: sessionId,
        command: `proxy:${reqUrl}`,
        mode: alignStats.breakpoints_injected > 0 ? "prefix_align" : "proxy_pass",
        backend: engine.activeBackend,
        raw_tokens: alignStats.raw_tokens,
        kept_tokens: alignStats.kept_tokens,
        saved_tokens: saved,
        reduction_pct: pct,
        cache_hit: cacheHit,
        redactions_count: alignStats.redactions_count,
        estimated_usd_saved: usdSaved,
        provider_input_tokens: usage.input_tokens,
        provider_output_tokens: usage.output_tokens,
        provider_cache_read_tokens: usage.cache_read_input_tokens,
        provider_cache_creation_tokens: usage.cache_creation_input_tokens,
        ...(missReason ? { cache_miss_reason: missReason } : {}),
      };

      engine.metrics.record(ev);
      engine.audit.append({
        actor: userId,
        session_id: sessionId,
        action: "proxy_request",
        target: reqUrl,
        decision: "allow",
        redactions_count: alignStats.redactions_count,
        raw_tokens: alignStats.raw_tokens,
        kept_tokens: alignStats.kept_tokens,
      });

      if (engine.policy.otel_endpoint) {
        void exportOtlpMetrics(engine.policy.otel_endpoint, engine.metrics.summarize(20));
      }
      broadcastTurn(ev);
      return ev;
    };

    if (options.dryRun) {
      const ev = finalizeTurnTelemetry({
        input_tokens: alignStats?.kept_tokens ?? 0,
        output_tokens: 0,
        cache_read_input_tokens: 0,
        cache_creation_input_tokens: 0,
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          dry_run: true,
          stats: alignStats,
          event: ev,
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
      let activeRes: Response | null = null;
      let activeProvider: FallbackProviderTarget["provider"] = "anthropic";
      let activeModel = String(parsedBody?.model ?? "");
      let failoverUsed = false;
      let failoverUpstream = routeDecision.upstreamUrl;

      try {
        activeRes = await fetch(`${routeDecision.upstreamUrl}${reqUrl}`, {
          method: req.method ?? "POST",
          headers: forwardHeaders,
          body: req.method === "GET" || req.method === "HEAD" ? undefined : outboundBody,
        });
      } catch (err) {
        if (fallbackProviders.length === 0) throw err;
      }

      const canonical = canonicalStates.get(sessionId);
      if (
        fallbackProviders.length > 0 &&
        canonical &&
        (!activeRes || isRetryableFailoverStatus(activeRes.status))
      ) {
        const wantStream = Boolean(parsedBody?.stream);
        for (const fb of fallbackProviders) {
          const translated = translateCanonicalToProvider(canonical, fb, wantStream);
          const fbHeaders: Record<string, string> = {
            ...Object.fromEntries(
              Object.entries(forwardHeaders).filter(
                ([k]) => fb.provider === "anthropic" || k.toLowerCase() !== "x-api-key",
              ),
            ),
            ...translated.extraHeaders,
          };
          try {
            const candidate = await fetch(
              `${fb.upstreamUrl.replace(/\/+$/, "")}${translated.path}`,
              {
                method: "POST",
                headers: fbHeaders,
                body: JSON.stringify(translated.body),
              },
            );
            activeRes = candidate;
            activeProvider = fb.provider;
            activeModel = fb.model;
            failoverUsed = true;
            failoverUpstream = fb.upstreamUrl;
            if (!isRetryableFailoverStatus(candidate.status)) {
              break;
            }
          } catch {
            // Try next fallback provider candidate cleanly.
          }
        }
      }

      if (!activeRes) {
        throw new Error("All upstream and fallback providers failed");
      }

      const responseHeaders: Record<string, string> = {};
      activeRes.headers.forEach((value, key) => {
        if (key.toLowerCase() !== "transfer-encoding" && key.toLowerCase() !== "content-length") {
          responseHeaders[key] = value;
        }
      });
      responseHeaders["x-ctxguard-sticky-node"] = routeDecision.upstreamUrl;
      responseHeaders["x-ctxguard-route-tier"] = routeDecision.tier;
      responseHeaders["x-ctxguard-route-reason"] = routeDecision.reason;
      if (failoverUsed) {
        responseHeaders["x-ctxguard-failover-used"] = "true";
        responseHeaders["x-ctxguard-failover-provider"] = activeProvider;
        responseHeaders["x-ctxguard-failover-upstream"] = failoverUpstream;
      }
      if (alignStats) {
        responseHeaders["x-ctxguard-saved-tokens"] = String(alignStats.saved_tokens);
        responseHeaders["x-ctxguard-redactions"] = String(alignStats.redactions_count);
      }

      const contentType = activeRes.headers.get("content-type") ?? "";
      const isSse = contentType.includes("text/event-stream");
      res.writeHead(activeRes.status, responseHeaders);

      const usageAcc: ProviderUsageMetrics = {
        input_tokens: 0,
        output_tokens: 0,
        cache_read_input_tokens: 0,
        cache_creation_input_tokens: 0,
      };

      if (isSse && activeRes.body) {
        // Zero-buffering SSE passthrough: write every chunk to client immediately while inspecting usage frames.
        const reader = activeRes.body.getReader();
        const decoder = new TextDecoder();
        let lineBuffer = "";

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) {
            res.write(value);
            lineBuffer += decoder.decode(value, { stream: true });
            const lines = lineBuffer.split(/\r?\n/);
            lineBuffer = lines.pop() ?? "";
            for (const line of lines) {
              const trimmed = line.trim();
              if (trimmed.startsWith("data:")) {
                const jsonStr = trimmed.slice(5).trim();
                if (jsonStr && jsonStr !== "[DONE]") {
                  try {
                    const parsedChunk = JSON.parse(jsonStr) as Record<string, unknown>;
                    extractUsageFromPayload(parsedChunk, usageAcc);
                  } catch {
                    // Ignore non-JSON keepalives.
                  }
                }
              }
            }
          }
        }
        res.end();
        finalizeTurnTelemetry(usageAcc);
      } else {
        let buf = Buffer.from(await activeRes.arrayBuffer());
        if (contentType.includes("application/json")) {
          try {
            const parsedRes = JSON.parse(buf.toString("utf-8")) as Record<string, unknown>;
            extractUsageFromPayload(parsedRes, usageAcc);
            if (
              failoverUsed &&
              reqUrl.startsWith("/v1/messages") &&
              activeProvider !== "anthropic"
            ) {
              buf = Buffer.from(
                JSON.stringify(
                  normalizeFailoverResponseBody(activeProvider, parsedRes, activeModel),
                ),
                "utf-8",
              );
            }
          } catch {
            // Non-JSON error body.
          }
        }
        res.end(buf);
        finalizeTurnTelemetry(usageAcc);
      }
    } catch (err) {
      if (!res.headersSent) {
        res.writeHead(502, { "content-type": "application/json" });
      }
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
        for (const sub of sseSubscribers) {
          if (!sub.writableEnded) sub.end();
        }
        sseSubscribers.clear();
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
