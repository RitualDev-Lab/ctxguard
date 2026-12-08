import { randomBytes, timingSafeEqual } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { CtxGuardEngine } from "../core/engine.js";
import { estimateUsdSaved } from "../telemetry/metrics.js";
import { exportOtlpMetrics, formatPrometheusMetrics } from "../telemetry/otel.js";
import type { SavingsEvent } from "../types.js";
import { stripTrailingSlashes } from "../utils/string.js";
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

export interface ProxyTenantKey {
  key: string;
  tenantId?: string;
  role?: "admin" | "tenant";
}

export interface LlmProxyOptions {
  port?: number;
  host?: string;
  apiKey?: string;
  tenantKeys?: ProxyTenantKey[];
  requireAuth?: boolean;
  maxSessions?: number;
  sessionTtlMs?: number;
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
  getActiveSessionCount: () => number;
  close: () => Promise<void>;
}

const DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024;
const DEFAULT_MAX_SESSIONS = 1000;
const DEFAULT_SESSION_TTL_MS = 60 * 60 * 1000;

interface BoundedEntry<T> {
  value: T;
  expiresAt: number;
}

/**
 * Fixed-capacity LRU + TTL map preventing unbounded session state growth.
 */
export class BoundedSessionMap<T> {
  private readonly store = new Map<string, BoundedEntry<T>>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;

  constructor(maxEntries = DEFAULT_MAX_SESSIONS, ttlMs = DEFAULT_SESSION_TTL_MS) {
    this.maxEntries = Math.max(1, Math.floor(maxEntries));
    this.ttlMs = Math.max(1, Math.floor(ttlMs));
  }

  get size(): number {
    this.pruneExpired();
    return this.store.size;
  }

  pruneExpired(now = Date.now()): void {
    for (const [key, entry] of this.store.entries()) {
      if (now >= entry.expiresAt) {
        this.store.delete(key);
      }
    }
  }

  get(key: string, now = Date.now()): T | undefined {
    const entry = this.store.get(key);
    if (!entry) return undefined;
    if (now >= entry.expiresAt) {
      this.store.delete(key);
      return undefined;
    }
    // Refresh LRU order on read.
    this.store.delete(key);
    this.store.set(key, { value: entry.value, expiresAt: now + this.ttlMs });
    return entry.value;
  }

  set(key: string, value: T, now = Date.now()): void {
    this.pruneExpired(now);
    if (this.store.has(key)) {
      this.store.delete(key);
    }
    while (this.store.size >= this.maxEntries) {
      const oldest = this.store.keys().next().value;
      if (oldest === undefined) break;
      this.store.delete(oldest);
    }
    this.store.set(key, { value, expiresAt: now + this.ttlMs });
  }

  clear(): void {
    this.store.clear();
  }
}

function constantTimeTokenEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  const slotSize = Math.max(bufA.length, bufB.length, 64);
  const paddedA = Buffer.alloc(slotSize + 4);
  const paddedB = Buffer.alloc(slotSize + 4);
  paddedA.writeUInt32BE(bufA.length, 0);
  paddedB.writeUInt32BE(bufB.length, 0);
  bufA.copy(paddedA, 4);
  bufB.copy(paddedB, 4);
  return timingSafeEqual(paddedA, paddedB);
}

function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase();
  return normalized === "127.0.0.1" || normalized === "localhost" || normalized === "::1";
}

function extractProxyCredential(req: http.IncomingMessage): string {
  const proxyToken = req.headers["x-ctxguard-token"];
  if (typeof proxyToken === "string" && proxyToken.trim()) {
    return proxyToken.trim();
  }
  const authHeader = req.headers.authorization;
  if (typeof authHeader === "string" && authHeader.toLowerCase().startsWith("bearer ")) {
    return authHeader.slice(7).trim();
  }
  const apiKeyHeader = req.headers["x-api-key"];
  if (typeof apiKeyHeader === "string" && apiKeyHeader.trim()) {
    return apiKeyHeader.trim();
  }
  return "";
}

function parseEnvTenantKeys(): ProxyTenantKey[] {
  const raw = process.env.CTXGUARD_PROXY_TENANT_KEYS;
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is ProxyTenantKey =>
        Boolean(item) &&
        typeof item === "object" &&
        typeof (item as ProxyTenantKey).key === "string" &&
        (item as ProxyTenantKey).key.length > 0,
    );
  } catch {
    return [];
  }
}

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
  const upstreamBase = stripTrailingSlashes(
    options.upstreamUrl ?? process.env.CTXGUARD_UPSTREAM_URL ?? "https://api.anthropic.com",
  );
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

  const host = options.host ?? "127.0.0.1";
  const adminApiKey = options.apiKey ?? process.env.CTXGUARD_PROXY_API_KEY ?? "";
  const tenantKeys = options.tenantKeys ?? parseEnvTenantKeys();
  const isProduction = process.env.NODE_ENV === "production";
  const authEnabled =
    Boolean(adminApiKey) ||
    tenantKeys.length > 0 ||
    options.requireAuth === true ||
    isProduction ||
    !isLoopbackHost(host);
  const resolvedAdminKey =
    adminApiKey || (authEnabled && tenantKeys.length === 0 ? randomBytes(24).toString("hex") : "");

  const envMaxSessions = Number.parseInt(process.env.CTXGUARD_MAX_SESSIONS ?? "", 10);
  const maxSessions =
    options.maxSessions ??
    (Number.isFinite(envMaxSessions) && envMaxSessions > 0 ? envMaxSessions : DEFAULT_MAX_SESSIONS);
  const envSessionTtl = Number.parseInt(process.env.CTXGUARD_SESSION_TTL_MS ?? "", 10);
  const sessionTtlMs =
    options.sessionTtlMs ??
    (Number.isFinite(envSessionTtl) && envSessionTtl > 0 ? envSessionTtl : DEFAULT_SESSION_TTL_MS);

  const sseSubscribers = new Map<http.ServerResponse, { tenantId?: string; sessionId?: string }>();
  const sessionPrefixes = new BoundedSessionMap<PrefixFingerprint>(maxSessions, sessionTtlMs);
  const sessionImageHashes = new BoundedSessionMap<Map<string, number>>(maxSessions, sessionTtlMs);
  const canonicalStates = new BoundedSessionMap<CanonicalSessionState>(maxSessions, sessionTtlMs);

  const authenticateProxyAdminOrTenant = (
    req: http.IncomingMessage,
  ): { authorized: boolean; tenantId?: string; isAdmin: boolean } => {
    const token = extractProxyCredential(req);
    if (!authEnabled) {
      return { authorized: true, isAdmin: true };
    }
    if (!token) {
      return { authorized: false, isAdmin: false };
    }
    if (resolvedAdminKey && constantTimeTokenEquals(token, resolvedAdminKey)) {
      return { authorized: true, isAdmin: true };
    }
    for (const entry of tenantKeys) {
      if (entry.key && constantTimeTokenEquals(token, entry.key)) {
        return {
          authorized: true,
          tenantId: entry.tenantId,
          isAdmin: entry.role === "admin",
        };
      }
    }
    return { authorized: false, isAdmin: false };
  };

  const broadcastTurn = (event: SavingsEvent): void => {
    if (sseSubscribers.size === 0) return;
    const evTenant = event.tenant_id ?? event.user_id;
    for (const [sub, scope] of sseSubscribers.entries()) {
      if (sub.writableEnded) {
        sseSubscribers.delete(sub);
        continue;
      }
      if (scope.tenantId && evTenant !== scope.tenantId) {
        continue;
      }
      if (scope.sessionId && event.session_id !== scope.sessionId) {
        continue;
      }
      const payload = JSON.stringify({
        event,
        summary: engine.metrics.summarize(20, {
          tenantId: scope.tenantId,
          sessionId: scope.sessionId,
        }),
      });
      sub.write(`data: ${payload}\n\n`);
    }
  };

  const server = http.createServer(async (req, res) => {
    const parsedReqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = parsedReqUrl.pathname;
    const reqUrl = `${pathname}${parsedReqUrl.search}`;

    if (req.method === "GET" && pathname === "/healthz") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          backend: engine.activeBackend,
          prefix_alignment: engine.policy.prefix_alignment,
          adaptive_budget: engine.policy.adaptive_budget,
          redact_secrets: engine.policy.redact_secrets,
          auth_required: authEnabled,
          active_sessions: sessionPrefixes.size,
          max_sessions: maxSessions,
          session_ttl_ms: sessionTtlMs,
          sse_streaming: true,
        }),
      );
      return;
    }

    const isTelemetryOrDashboardRoute =
      req.method === "GET" &&
      (pathname === "/events" ||
        pathname === "/metrics" ||
        pathname === "/api/stats" ||
        pathname === "/dashboard" ||
        pathname === "/");

    if (isTelemetryOrDashboardRoute) {
      const auth = authenticateProxyAdminOrTenant(req);
      if (!auth.authorized) {
        res.writeHead(401, {
          "content-type": "application/json",
          "www-authenticate": 'Bearer realm="ctxguard-proxy"',
        });
        res.end(JSON.stringify({ error: "Unauthorized: valid bearer token or API key required" }));
        return;
      }

      const queryTenant = parsedReqUrl.searchParams.get("tenant") ?? undefined;
      const querySession = parsedReqUrl.searchParams.get("session") ?? undefined;
      if (auth.tenantId && queryTenant && queryTenant !== auth.tenantId) {
        res.writeHead(403, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Forbidden: tenant scope mismatch" }));
        return;
      }
      const effectiveTenantId = auth.tenantId ?? (auth.isAdmin ? queryTenant : undefined);
      const filter =
        effectiveTenantId || querySession
          ? { tenantId: effectiveTenantId, sessionId: querySession }
          : undefined;

      if (pathname === "/events") {
        res.writeHead(200, {
          "content-type": "text/event-stream; charset=utf-8",
          "cache-control": "no-cache, no-transform",
          connection: "keep-alive",
        });
        res.write(`data: ${JSON.stringify({ summary: engine.metrics.summarize(20, filter) })}\n\n`);
        sseSubscribers.set(res, { tenantId: effectiveTenantId, sessionId: querySession });
        req.on("close", () => {
          sseSubscribers.delete(res);
        });
        return;
      }

      if (pathname === "/metrics") {
        const summary = engine.metrics.summarize(50, filter);
        res.writeHead(200, { "content-type": "text/plain; version=0.0.4; charset=utf-8" });
        res.end(formatPrometheusMetrics(summary));
        return;
      }

      if (pathname === "/api/stats") {
        const summary = engine.metrics.summarize(50, filter);
        const audit = engine.audit.verify();
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify(
            {
              ...summary,
              audit,
              ...(effectiveTenantId ? { tenant_scope: effectiveTenantId } : {}),
              ...(querySession ? { session_scope: querySession } : {}),
            },
            null,
            2,
          ),
        );
        return;
      }

      const scopedSummary = engine.metrics.summarize(20, filter);
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(renderDashboardHtml(engine, scopedSummary));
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
    const tenantHeader = req.headers["x-ctxguard-tenant"];
    const sessionHeader = req.headers["x-ctxguard-session"] ?? req.headers["x-session-id"];
    const proxyToken = req.headers["x-ctxguard-token"];
    let authenticatedTenantId: string | undefined;
    if (typeof proxyToken === "string" && proxyToken.trim()) {
      const tok = proxyToken.trim();
      for (const entry of tenantKeys) {
        if (entry.key && constantTimeTokenEquals(tok, entry.key)) {
          authenticatedTenantId = entry.tenantId;
          break;
        }
      }
    }
    const userId =
      typeof userIdHeader === "string" && userIdHeader.trim()
        ? userIdHeader.trim()
        : (process.env.CTXGUARD_USER ?? "proxy-client");
    const tenantId =
      authenticatedTenantId ??
      (typeof tenantHeader === "string" && tenantHeader.trim() ? tenantHeader.trim() : userId);
    const rawSessionId =
      typeof sessionHeader === "string" && sessionHeader.trim() ? sessionHeader.trim() : userId;
    const sessionId = rawSessionId;
    const sessionStateKey = `${tenantId}:${sessionId}`;

    let outboundBody = rawBody;
    let alignStats: PrefixAlignStats | null = null;
    let prevFingerprint: PrefixFingerprint | undefined;
    let parsedBody: Record<string, unknown> | null = null;

    if (req.method === "POST" && rawBody.trim().startsWith("{")) {
      try {
        const parsed = JSON.parse(rawBody) as Record<string, unknown>;
        let imgMap = sessionImageHashes.get(sessionStateKey);
        if (!imgMap) {
          imgMap = new Map<string, number>();
          sessionImageHashes.set(sessionStateKey, imgMap);
        }
        const aligned = alignPromptPayload(parsed, {
          prefixAlignment: engine.policy.prefix_alignment,
          redactSecrets: engine.policy.redact_secrets,
          seenImageHashes: imgMap,
        });
        parsedBody = aligned.body;
        alignStats = aligned.stats;
        canonicalStates.set(sessionStateKey, buildCanonicalSessionState(sessionId, parsedBody));
        prevFingerprint = sessionPrefixes.get(sessionStateKey);
        sessionPrefixes.set(sessionStateKey, {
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
        tenant_id: tenantId,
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
      if (
        lower === "host" ||
        lower === "content-length" ||
        lower === "connection" ||
        lower === "x-ctxguard-token" ||
        lower === "x-ctxguard-tenant"
      ) {
        continue;
      }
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

      const canonical = canonicalStates.get(sessionStateKey);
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
              `${stripTrailingSlashes(fb.upstreamUrl)}${translated.path}`,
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
    getActiveSessionCount: () => sessionPrefixes.size,
    close: () =>
      new Promise<void>((resolve, reject) => {
        for (const sub of sseSubscribers.keys()) {
          if (!sub.writableEnded) sub.end();
        }
        sseSubscribers.clear();
        sessionPrefixes.clear();
        sessionImageHashes.clear();
        canonicalStates.clear();
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
