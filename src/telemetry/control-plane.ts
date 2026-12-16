import fs from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import type { CtxGuardEngine } from "../core/engine.js";
import {
  type SignedPolicyBundle,
  applySignedPolicyBundle,
  fetchAndApplyPolicyBundle,
} from "../security/policy-bundle.js";
import { parsePolicyToml } from "../security/policy.js";
import { stripTrailingSlashes } from "../utils/string.js";
import { type ContextDebtReport, analyzeContextDebt } from "./context-debt.js";

export interface SsoScimIdentity {
  sso_subject: string;
  scim_external_id: string;
  team: string;
}

export interface ControlPlaneEnrollment {
  version: number;
  control_plane_url: string;
  org: string;
  identity: SsoScimIdentity;
  token_env: string;
  token?: string;
  enrolled_at: string;
  source?: "workspace" | "mdm" | "agentshield";
}

export interface TelemetrySyncPayload {
  org: string;
  identity: SsoScimIdentity;
  workspace: string;
  summary: ReturnType<CtxGuardEngine["metrics"]["summarize"]>;
  audit_sources: ReturnType<CtxGuardEngine["audit"]["summarizeBySource"]>;
}

/**
 * Normalize SSO / SCIM headers or CLI identity claims into deterministic org team attribution.
 */
export function resolveSsoIdentity(input: {
  ssoSubject?: string;
  scimExternalId?: string;
  team?: string;
  fallbackUser?: string;
}): SsoScimIdentity {
  const sso_subject =
    input.ssoSubject?.trim() ||
    process.env.CTXGUARD_SSO_SUBJECT ||
    input.fallbackUser?.trim() ||
    process.env.USER ||
    process.env.USERNAME ||
    "dev@local";
  const scim_external_id =
    input.scimExternalId?.trim() ||
    process.env.CTXGUARD_SCIM_ID ||
    `scim:${sso_subject.replace(/[^A-Za-z0-9_@.-]/g, "_")}`;
  const inferredTeam = sso_subject.includes("@")
    ? (sso_subject.split("@")[1]?.split(".")[0] ?? "engineering")
    : "engineering";
  const team = input.team?.trim() || process.env.CTXGUARD_TEAM || inferredTeam;
  return { sso_subject, scim_external_id, team };
}

export function enrollmentPath(workspaceDir = process.cwd()): string {
  return path.join(workspaceDir, ".ctxguard", "cloud.json");
}

export function getMdmEnrollmentPath(): string {
  if (process.env.RITUALDEV_MDM_PATH) {
    return process.env.RITUALDEV_MDM_PATH;
  }
  if (process.platform === "win32") {
    const programData = process.env.ProgramData || "C:\\ProgramData";
    return path.join(programData, "RitualDev", "enroll.json");
  }
  return "/etc/ritualdev/enroll.json";
}

function readJsonRecord(filePath: string): Record<string, unknown> | null {
  if (!fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf-8")) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export function loadControlPlaneEnrollment(
  workspaceDir = process.cwd(),
): ControlPlaneEnrollment | null {
  const file = enrollmentPath(workspaceDir);
  if (fs.existsSync(file)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(file, "utf-8")) as ControlPlaneEnrollment;
      return { ...parsed, source: "workspace" };
    } catch {
      return null;
    }
  }

  // Fallback 1: System-wide MDM enrollment (/etc/ritualdev/enroll.json or %ProgramData%\RitualDev\enroll.json)
  const mdm = readJsonRecord(getMdmEnrollmentPath());
  const mdmOrg = String(mdm?.orgId || mdm?.org || "").trim();
  if (mdmOrg) {
    return {
      version: 1,
      control_plane_url: stripTrailingSlashes(
        String(mdm?.endpoint || "https://shield.ritualdev.in"),
      ),
      org: mdmOrg,
      identity: resolveSsoIdentity({
        ssoSubject: typeof mdm?.ssoSubject === "string" ? mdm.ssoSubject : undefined,
        team: typeof mdm?.team === "string" ? mdm.team : undefined,
      }),
      token_env: "CTXGUARD_CLOUD_TOKEN",
      ...(typeof mdm?.token === "string" && mdm.token.trim() ? { token: mdm.token.trim() } : {}),
      enrolled_at: String(mdm?.enrolledAt || new Date().toISOString()),
      source: "mdm",
    };
  }

  // Fallback 2: Shared ~/.agentshield/credentials.json on developer workstation
  const asCreds = readJsonRecord(path.join(homedir(), ".agentshield", "credentials.json"));
  const asOrg = String(asCreds?.orgId || "").trim();
  if (asOrg) {
    return {
      version: 1,
      control_plane_url: stripTrailingSlashes(
        String(asCreds?.endpoint || "https://shield.ritualdev.in"),
      ),
      org: asOrg,
      identity: resolveSsoIdentity({}),
      token_env: "AGENTSHIELD_TOKEN",
      ...(typeof asCreds?.token === "string" && asCreds.token.trim()
        ? { token: asCreds.token.trim() }
        : {}),
      enrolled_at: String(asCreds?.lastLogin || new Date().toISOString()),
      source: "agentshield",
    };
  }

  return null;
}

/**
 * Enroll workspace into an enterprise Cloud Control Plane (`ctxguard login`), storing metadata
 * without persisting raw bearer tokens to git-tracked workspace config.
 */
export function enrollControlPlane(
  workspaceDir: string,
  options: {
    url: string;
    org: string;
    ssoSubject?: string;
    scimExternalId?: string;
    team?: string;
    tokenEnv?: string;
  },
): ControlPlaneEnrollment {
  const record: ControlPlaneEnrollment = {
    version: 1,
    control_plane_url: stripTrailingSlashes(options.url),
    org: options.org.trim(),
    identity: resolveSsoIdentity({
      ssoSubject: options.ssoSubject,
      scimExternalId: options.scimExternalId,
      team: options.team,
    }),
    token_env: options.tokenEnv ?? "CTXGUARD_CLOUD_TOKEN",
    enrolled_at: new Date().toISOString(),
  };

  const file = enrollmentPath(workspaceDir);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, `${JSON.stringify(record, null, 2)}\n`, "utf-8");
  return record;
}

/**
 * Push team-attributed savings telemetry to the hosted Control Plane and optionally pull/verify
 * signed org-wide `ctxguard.toml` policy bundles.
 */
export async function syncWithControlPlane(
  workspaceDir: string,
  engine: CtxGuardEngine,
  options: {
    policyUrl?: string;
    policySecret?: string;
    token?: string;
  } = {},
): Promise<{
  ok: boolean;
  status: number;
  telemetry_sent: boolean;
  policy_updated: boolean;
  org: string;
  team: string;
}> {
  const enrolled = loadControlPlaneEnrollment(workspaceDir);
  if (!enrolled) {
    throw new Error("Workspace is not enrolled in a control plane. Run 'ctxguard login' first.");
  }

  const token =
    options.token?.trim() ||
    process.env[enrolled.token_env]?.trim() ||
    process.env.AGENTSHIELD_TOKEN?.trim() ||
    process.env.CTXGUARD_CLOUD_TOKEN?.trim() ||
    enrolled.token;
  const payload: TelemetrySyncPayload = {
    org: enrolled.org,
    identity: enrolled.identity,
    workspace: path.basename(path.resolve(workspaceDir)),
    summary: engine.metrics.summarize(20),
    audit_sources: engine.audit.summarizeBySource(),
  };

  const headers: Record<string, string> = {
    "content-type": "application/json",
    "x-agentshield-org": enrolled.org,
  };
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(`${enrolled.control_plane_url}/api/v1/telemetry/ingest`, {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(5000),
  });

  const responseBody = (await res
    .clone()
    .json()
    .catch(() => null)) as {
    policy_toml?: string;
    policy_bundle?: SignedPolicyBundle;
  } | null;

  let policyUpdated = false;
  if (options.policyUrl) {
    await fetchAndApplyPolicyBundle(options.policyUrl, workspaceDir, options.policySecret);
    policyUpdated = true;
  } else if (res.ok && responseBody?.policy_bundle) {
    applySignedPolicyBundle(workspaceDir, responseBody.policy_bundle, options.policySecret);
    policyUpdated = true;
  } else if (
    res.ok &&
    typeof responseBody?.policy_toml === "string" &&
    responseBody.policy_toml.trim()
  ) {
    parsePolicyToml(responseBody.policy_toml);
    fs.writeFileSync(path.join(workspaceDir, "ctxguard.toml"), responseBody.policy_toml, "utf-8");
    policyUpdated = true;
  }

  return {
    ok: res.ok,
    status: res.status,
    telemetry_sent: res.ok,
    policy_updated: policyUpdated,
    org: enrolled.org,
    team: enrolled.identity.team,
  };
}

/**
 * Build scheduled Slack Block Kit or GitHub PR Markdown digest payloads from Context Debt mining.
 */
export function buildContextDebtDigest(
  workspaceDir: string,
  channel: "slack" | "github-pr",
  debtReport: ContextDebtReport = analyzeContextDebt(workspaceDir, { topN: 5 }),
): unknown {
  if (channel === "slack") {
    const blocks: Array<Record<string, unknown>> = [
      {
        type: "header",
        text: {
          type: "plain_text",
          text: `ctxguard Weekly Context Debt Digest ($${debtReport.total_estimated_usd_burn.toFixed(4)} est. waste)`,
        },
      },
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: `*Raw Tokens Burned:* ${debtReport.total_raw_tokens_burned.toLocaleString()} across ${debtReport.hotspots.length} hotspots`,
        },
      },
    ];
    for (const h of debtReport.hotspots) {
      blocks.push({
        type: "section",
        text: {
          type: "mrkdwn",
          text: `*[${h.severity.toUpperCase()}]* \`${h.target}\` (${h.category}) — ${h.total_raw_tokens.toLocaleString()} tokens\n> ${h.remediation}`,
        },
      });
    }
    return { blocks, summary: debtReport };
  }

  const lines = [
    "## ctxguard Scheduled Context Debt Digest",
    "",
    `- **Raw Tokens Burned**: ${debtReport.total_raw_tokens_burned.toLocaleString()}`,
    `- **Estimated Waste**: **$${debtReport.total_estimated_usd_burn.toFixed(4)}**`,
    "",
  ];
  for (const h of debtReport.hotspots) {
    lines.push(
      `- **[${h.severity.toUpperCase()}] \`${h.target}\`** (\`${h.category}\`, ${h.total_raw_tokens.toLocaleString()} tokens): ${h.remediation}`,
    );
  }
  return { body: lines.join("\n"), summary: debtReport };
}

export async function shipContextDebtDigest(
  endpointUrl: string,
  workspaceDir: string,
  channel: "slack" | "github-pr",
  token?: string,
): Promise<{ ok: boolean; status: number; hotspot_count: number }> {
  const report = analyzeContextDebt(workspaceDir, { topN: 5 });
  const payload = buildContextDebtDigest(workspaceDir, channel, report);
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(endpointUrl, {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(5000),
  });

  return { ok: res.ok, status: res.status, hotspot_count: report.hotspots.length };
}
