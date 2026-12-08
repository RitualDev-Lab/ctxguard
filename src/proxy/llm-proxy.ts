import http from "node:http";
import type { AddressInfo } from "node:net";
import { CtxGuardEngine } from "../core/engine.js";
import { estimateUsdSaved } from "../telemetry/metrics.js";
import { exportOtlpMetrics, formatPrometheusMetrics } from "../telemetry/otel.js";
import type { SavingsEvent } from "../types.js";
import {
  type AlignedPayloadResult,
  type PrefixAlignStats,
  type PrefixFingerprint,
  type ProviderUsageMetrics,
  alignPromptPayload,
  attributeCacheMiss,
  extractUsageFromPayload,
} from "./align.js";
import { renderDashboardHtml } from "./dashboard.js";
import {
  type CanonicalSessionState,
  type FallbackProviderTarget,
  buildCanonicalSessionState,
  isRetryableFailoverStatus,
  normalizeFailoverResponseBody,
  resolveCacheAwareRoute,
  translateCanonicalToProvider,
} from "./router.js";

export {
  alignPromptPayload,
  extractUsageFromPayload,
  renderDashboardHtml,
  type AlignedPayloadResult,
  type PrefixAlignStats,
  type ProviderUsageMetrics,
};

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
  maxBodyBytes?: number;
}

export interface RunningProxy {
  server: http.Server;
  url: string;
  port: number;
  close: () => Promise<void>;
}

const DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024;

class PayloadTooLargeError extends Error {
  constructor(limitBytes: number) {
    super(`Request body exceeded ${limitBytes} byte limit`);
    this.name = "PayloadTooLargeError";
  }
}

async function readRequestBody(req: http.IncomingMessage, maxBytes: number): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      // Drain remaining request data gently so HTTP 413 flushes cleanly before teardown.
      req.resume();
      throw new PayloadTooLargeError(maxBytes);
    }
    chunks.push(buf);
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
  const envMaxBody = Number.parseInt(process.env.CTXGUARD_MAX_BODY_BYTES ?? "", 10);
  const maxBodyBytes =
    options.maxBodyBytes ??
    (Number.isFinite(envMaxBody) && envMaxBody > 0 ? envMaxBody : DEFAULT_MAX_BODY_BYTES);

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

    let rawBody: string;
    try {
      rawBody = await readRequestBody(req, maxBodyBytes);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        if (!res.headersSent) {
          res.writeHead(413, {
            "content-type": "application/json",
            connection: "close",
          });
        }
        res.end(JSON.stringify({ error: err.message }), () => {
          req.destroy();
        });
        return;
      }
      throw err;
    }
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
            if (activeRes) {
              void activeRes.body?.cancel();
            }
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
