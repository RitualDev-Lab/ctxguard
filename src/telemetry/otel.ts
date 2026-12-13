import type { StatsSummary } from "../types.js";
import { CTXGUARD_VERSION } from "../version.js";

/**
 * Format multi-user OpenTelemetry savings metrics into Prometheus / OpenMetrics exposition text.
 */
export function formatPrometheusMetrics(summary: StatsSummary): string {
  const lines: string[] = [
    "# HELP ctxguard_raw_tokens_total Total raw uncompacted input tokens observed",
    "# TYPE ctxguard_raw_tokens_total counter",
    `ctxguard_raw_tokens_total ${summary.total_raw_tokens}`,
    "# HELP ctxguard_kept_tokens_total Total tokens forwarded after ctxguard compaction",
    "# TYPE ctxguard_kept_tokens_total counter",
    `ctxguard_kept_tokens_total ${summary.total_kept_tokens}`,
    "# HELP ctxguard_saved_tokens_total Total tokens saved from context and cache-read accumulation",
    "# TYPE ctxguard_saved_tokens_total counter",
    `ctxguard_saved_tokens_total ${summary.total_saved_tokens}`,
    "# HELP ctxguard_estimated_usd_saved_total Estimated USD saved across sessions",
    "# TYPE ctxguard_estimated_usd_saved_total counter",
    `ctxguard_estimated_usd_saved_total ${summary.estimated_usd_saved}`,
    "# HELP ctxguard_redactions_total Total secrets redacted prior to LLM prompt ingestion",
    "# TYPE ctxguard_redactions_total counter",
    `ctxguard_redactions_total ${summary.total_redactions}`,
    "# HELP ctxguard_cache_hits_total Total SHA-256 session diff cache hits",
    "# TYPE ctxguard_cache_hits_total counter",
    `ctxguard_cache_hits_total ${summary.cache_hits}`,
    "# HELP ctxguard_provider_cache_read_tokens_total Upstream billed prompt cache_read tokens",
    "# TYPE ctxguard_provider_cache_read_tokens_total counter",
    `ctxguard_provider_cache_read_tokens_total ${summary.provider_cache_read_tokens}`,
    "# HELP ctxguard_provider_cache_creation_tokens_total Upstream prompt cache_creation tokens",
    "# TYPE ctxguard_provider_cache_creation_tokens_total counter",
    `ctxguard_provider_cache_creation_tokens_total ${summary.provider_cache_creation_tokens}`,
    "# HELP ctxguard_user_saved_tokens_total Saved tokens partitioned by user_id",
    "# TYPE ctxguard_user_saved_tokens_total counter",
  ];

  for (const user of summary.by_user) {
    const safeUid = user.user_id.replace(/["\\]/g, "_");
    lines.push(`ctxguard_user_saved_tokens_total{user_id="${safeUid}"} ${user.saved_tokens}`);
  }

  return `${lines.join("\n")}\n`;
}

/**
 * Build an OTLP JSON ExportMetricsServiceRequest payload for upstream OpenTelemetry collectors.
 */
export function buildOtlpMetricsPayload(summary: StatsSummary): Record<string, unknown> {
  const timeUnixNano = `${Date.now()}000000`;
  return {
    resourceMetrics: [
      {
        resource: {
          attributes: [
            { key: "service.name", value: { stringValue: "ctxguard-gateway" } },
            { key: "service.version", value: { stringValue: CTXGUARD_VERSION } },
          ],
        },
        scopeMetrics: [
          {
            scope: { name: "ctxguard.telemetry", version: CTXGUARD_VERSION },
            metrics: [
              {
                name: "ctxguard.tokens.saved",
                unit: "{tokens}",
                sum: {
                  aggregationTemporality: 2,
                  isMonotonic: true,
                  dataPoints: summary.by_user.map((u) => ({
                    asInt: String(u.saved_tokens),
                    timeUnixNano,
                    attributes: [{ key: "user.id", value: { stringValue: u.user_id } }],
                  })),
                },
              },
              {
                name: "ctxguard.usd.saved",
                unit: "USD",
                sum: {
                  aggregationTemporality: 2,
                  isMonotonic: true,
                  dataPoints: [
                    {
                      asDouble: summary.estimated_usd_saved,
                      timeUnixNano,
                    },
                  ],
                },
              },
            ],
          },
        ],
      },
    ],
  };
}

/**
 * Push metrics snapshot to an OTLP HTTP JSON endpoint cleanly if configured.
 */
export async function exportOtlpMetrics(endpoint: string, summary: StatsSummary): Promise<boolean> {
  try {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(buildOtlpMetricsPayload(summary)),
      signal: AbortSignal.timeout(3000),
    });
    return res.ok;
  } catch {
    return false;
  }
}
