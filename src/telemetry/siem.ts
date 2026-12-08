import type { AuditEntry } from "../security/audit.js";

export type SiemVendor = "datadog" | "splunk" | "loki";

export interface SiemMetadata {
  org?: string;
  ssoSubject?: string;
}

/**
 * Formats immutable HMAC-chained audit records for enterprise SIEM ingestion
 * (Datadog Logs API v2, Splunk HEC, or Grafana Loki).
 */
export function formatSiemPayload(
  vendor: SiemVendor,
  entries: AuditEntry[],
  meta: SiemMetadata = {},
): unknown {
  if (vendor === "datadog") {
    return entries.map((e) => ({
      ddsource: "ctxguard",
      service: "ctxguard-gateway",
      hostname: e.actor,
      ddtags: [
        `decision:${e.decision}`,
        `action:${e.action}`,
        `session:${e.session_id}`,
        ...(meta.org ? [`org:${meta.org}`] : []),
        ...(meta.ssoSubject ? [`sso:${meta.ssoSubject}`] : []),
      ].join(","),
      message: `${e.action} on ${e.target} (${e.decision}, redacted=${e.redactions_count})`,
      ctxguard: e,
    }));
  }

  if (vendor === "splunk") {
    return entries
      .map((e) =>
        JSON.stringify({
          time: Math.floor(new Date(e.timestamp).getTime() / 1000) || Math.floor(Date.now() / 1000),
          sourcetype: "ctxguard:audit",
          source: "ctxguard-gateway",
          ...(meta.org ? { org: meta.org } : {}),
          ...(meta.ssoSubject ? { sso_subject: meta.ssoSubject } : {}),
          event: e,
        }),
      )
      .join("\n");
  }

  // Grafana Loki `/loki/api/v1/push`
  return {
    streams: [
      {
        stream: {
          job: "ctxguard",
          source: "audit_ledger",
          ...(meta.org ? { org: meta.org } : {}),
        },
        values: entries.map((e) => [
          `${Math.floor(new Date(e.timestamp).getTime() || Date.now())}000000`,
          JSON.stringify(e),
        ]),
      },
    ],
  };
}

export async function shipAuditToSiem(
  vendor: SiemVendor,
  endpoint: string,
  entries: AuditEntry[],
  token?: string,
): Promise<{ ok: boolean; status: number; shipped: number }> {
  if (entries.length === 0) {
    return { ok: true, status: 204, shipped: 0 };
  }
  const payload = formatSiemPayload(vendor, entries);
  const body = typeof payload === "string" ? payload : JSON.stringify(payload);
  const headers: Record<string, string> = {
    "content-type": "application/json",
  };
  if (token) {
    if (vendor === "datadog") headers["DD-API-KEY"] = token;
    else if (vendor === "splunk") headers.Authorization = `Splunk ${token}`;
    else headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(endpoint, {
    method: "POST",
    headers,
    body,
    signal: AbortSignal.timeout(5000),
  });
  return { ok: res.ok, status: res.status, shipped: res.ok ? entries.length : 0 };
}
