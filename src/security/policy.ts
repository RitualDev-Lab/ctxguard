import fs from "node:fs";
import path from "node:path";

export interface CtxGuardPolicy {
  redact_secrets: boolean;
  enforce_sandbox: boolean;
  cow_enabled: boolean;
  sandbox_allow_network: boolean;
  default_max_tokens: number;
  allow_external_paths: boolean;
  denied_paths: string[];
  blocked_commands: string[];
  enforce_db_policy: boolean;
  blocked_sql_patterns: string[];
  pii_mask_columns: string[];
  max_result_rows: number;
  shared_vault_enabled: boolean;
  prefix_alignment: boolean;
  adaptive_budget: boolean;
  max_identical_failures: number;
  max_session_tokens: number;
  price_per_million_input_usd: number;
  price_per_million_cache_read_usd: number;
  otel_endpoint?: string;
}

export interface UnifiedSecurityFabricContract {
  version: number;
  workspace_dir: string;
  policy_file: string;
  audit_ledger: string;
  vault_dir: string;
  engines: {
    ctxguard: { role: "context-and-mcp-proxy"; prefix_alignment: boolean };
    agentshield: { role: "cow-command-sandbox"; cow_enabled: boolean; allow_network: boolean };
    dbshield: {
      role: "sql-gateway-and-pii-masker";
      enforce_db_policy: boolean;
      max_result_rows: number;
    };
  };
  policy: CtxGuardPolicy;
}

export interface PolicyDecision {
  allowed: boolean;
  rule?: string;
  reason?: string;
}

export function defaultPolicy(): CtxGuardPolicy {
  return {
    redact_secrets: true,
    enforce_sandbox: true,
    cow_enabled: true,
    sandbox_allow_network: false,
    default_max_tokens: 2000,
    allow_external_paths: false,
    denied_paths: [".env", ".env.", ".ssh", ".aws", "id_rsa", "id_ed25519", "credentials.json"],
    blocked_commands: [
      "rm -rf /",
      "mkfs",
      "dd if=",
      "curl * | sh",
      "wget * | bash",
      ":(){ :|:& };:",
    ],
    enforce_db_policy: true,
    blocked_sql_patterns: [
      "DROP DATABASE",
      "DROP TABLE",
      "TRUNCATE TABLE",
      "ALTER SYSTEM",
      "DELETE FROM * WHERE 1=1",
      "INTO OUTFILE",
    ],
    pii_mask_columns: ["ssn", "password_hash", "api_key", "secret", "token", "credit_card"],
    max_result_rows: 500,
    shared_vault_enabled: true,
    prefix_alignment: true,
    adaptive_budget: true,
    max_identical_failures: 5,
    max_session_tokens: 250000,
    price_per_million_input_usd: 3.0,
    price_per_million_cache_read_usd: 0.3,
  };
}

export function parsePolicyToml(tomlRaw: string): CtxGuardPolicy {
  const policy = defaultPolicy();
  for (const rawLine of tomlRaw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith("[")) continue;
    const eqIdx = line.indexOf("=");
    if (eqIdx === -1) continue;
    const key = line.slice(0, eqIdx).trim();
    const val = line.slice(eqIdx + 1).trim();

    switch (key) {
      case "redact_secrets":
        policy.redact_secrets = val === "true";
        break;
      case "enforce_sandbox":
        policy.enforce_sandbox = val === "true";
        break;
      case "cow_enabled":
        policy.cow_enabled = val === "true";
        break;
      case "sandbox_allow_network":
        policy.sandbox_allow_network = val === "true";
        break;
      case "enforce_db_policy":
        policy.enforce_db_policy = val === "true";
        break;
      case "shared_vault_enabled":
        policy.shared_vault_enabled = val === "true";
        break;
      case "max_result_rows": {
        const parsed = Number.parseInt(val, 10);
        if (Number.isFinite(parsed) && parsed > 0) policy.max_result_rows = parsed;
        break;
      }
      case "blocked_sql_patterns":
        policy.blocked_sql_patterns = parseStringArray(val);
        break;
      case "pii_mask_columns":
        policy.pii_mask_columns = parseStringArray(val);
        break;
      case "allow_external_paths":
        policy.allow_external_paths = val === "true";
        break;
      case "prefix_alignment":
        policy.prefix_alignment = val === "true";
        break;
      case "adaptive_budget":
        policy.adaptive_budget = val === "true";
        break;
      case "max_identical_failures": {
        const parsed = Number.parseInt(val, 10);
        if (Number.isFinite(parsed) && parsed > 0) policy.max_identical_failures = parsed;
        break;
      }
      case "max_session_tokens": {
        const parsed = Number.parseInt(val, 10);
        if (Number.isFinite(parsed) && parsed > 0) policy.max_session_tokens = parsed;
        break;
      }
      case "default_max_tokens": {
        const parsed = Number.parseInt(val, 10);
        if (Number.isFinite(parsed) && parsed > 0) policy.default_max_tokens = parsed;
        break;
      }
      case "price_per_million_input_usd": {
        const parsed = Number.parseFloat(val);
        if (Number.isFinite(parsed) && parsed >= 0) policy.price_per_million_input_usd = parsed;
        break;
      }
      case "price_per_million_cache_read_usd": {
        const parsed = Number.parseFloat(val);
        if (Number.isFinite(parsed) && parsed >= 0)
          policy.price_per_million_cache_read_usd = parsed;
        break;
      }
      case "otel_endpoint": {
        const cleaned = val.replace(/^['"]|['"]$/g, "");
        if (cleaned) policy.otel_endpoint = cleaned;
        break;
      }
      case "denied_paths":
        policy.denied_paths = parseStringArray(val);
        break;
      case "blocked_commands":
        policy.blocked_commands = parseStringArray(val);
        break;
      default:
        break;
    }
  }
  return policy;
}

function parseStringArray(raw: string): string[] {
  return raw
    .replace(/^\[|\]$/g, "")
    .split(",")
    .map((item) => item.trim().replace(/^['"]|['"]$/g, ""))
    .filter(Boolean);
}

export function loadWorkspacePolicy(workspaceDir = process.cwd()): CtxGuardPolicy {
  const candidates = [
    path.join(workspaceDir, "ctxguard.toml"),
    path.join(workspaceDir, ".ctxguard", "policy.toml"),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return parsePolicyToml(fs.readFileSync(candidate, "utf-8"));
    }
  }
  return defaultPolicy();
}

export function evaluatePathPolicy(
  workspaceDir: string,
  targetPath: string,
  policy: CtxGuardPolicy,
): PolicyDecision {
  if (!policy.enforce_sandbox) return { allowed: true };

  if (!policy.allow_external_paths) {
    const root = path.resolve(workspaceDir);
    const resolved = path.resolve(root, targetPath);
    const rel = path.relative(root, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      return {
        allowed: false,
        rule: "sandbox.allow_external_paths=false",
        reason: `Path '${targetPath}' escapes workspace boundary`,
      };
    }
  }

  const lower = targetPath.replace(/\\/g, "/").toLowerCase();
  for (const denied of policy.denied_paths) {
    const pat = denied.replace(/\*/g, "").toLowerCase();
    if (pat && lower.includes(pat)) {
      return {
        allowed: false,
        rule: `sandbox.denied_paths:${denied}`,
        reason: `Blocked access to sensitive path matching '${denied}'`,
      };
    }
  }

  return { allowed: true };
}

function matchWildcardPattern(lowerInput: string, pattern: string): boolean {
  const patLower = pattern.toLowerCase();
  const starIdx = patLower.indexOf("*");
  if (starIdx !== -1) {
    const left = patLower.slice(0, starIdx).trim();
    const right = patLower.slice(starIdx + 1).trim();
    const pos = lowerInput.indexOf(left);
    return pos !== -1 && lowerInput.slice(pos + left.length).includes(right);
  }
  return lowerInput.includes(patLower);
}

export function evaluateCommandPolicy(command: string, policy: CtxGuardPolicy): PolicyDecision {
  if (!policy.enforce_sandbox) return { allowed: true };

  const lower = command.trim().toLowerCase();
  for (const pattern of policy.blocked_commands) {
    if (matchWildcardPattern(lower, pattern)) {
      return {
        allowed: false,
        rule: `sandbox.blocked_commands:${pattern}`,
        reason: `Blocked dangerous shell pattern '${pattern}'`,
      };
    }
  }

  return { allowed: true };
}

/**
 * Evaluate SQL statements for DBShield gateway integration using unified `ctxguard.toml` rules.
 */
export function evaluateSqlPolicy(sql: string, policy: CtxGuardPolicy): PolicyDecision {
  if (!policy.enforce_db_policy) return { allowed: true };
  const normalized = sql.replace(/\s+/g, " ").trim().toLowerCase();
  for (const pattern of policy.blocked_sql_patterns) {
    if (matchWildcardPattern(normalized, pattern)) {
      return {
        allowed: false,
        rule: `dbshield.blocked_sql_patterns:${pattern}`,
        reason: `Blocked dangerous SQL statement matching '${pattern}'`,
      };
    }
  }
  return { allowed: true };
}

export function buildUnifiedFabricContract(
  workspaceDir = process.cwd(),
  policy = loadWorkspacePolicy(workspaceDir),
): UnifiedSecurityFabricContract {
  const tomlPath = fs.existsSync(path.join(workspaceDir, "ctxguard.toml"))
    ? path.join(workspaceDir, "ctxguard.toml")
    : path.join(workspaceDir, ".ctxguard", "policy.toml");
  return {
    version: 1,
    workspace_dir: workspaceDir,
    policy_file: tomlPath,
    audit_ledger: path.join(workspaceDir, ".ctxguard", "audit.jsonl"),
    vault_dir: path.join(workspaceDir, ".ctxguard", "vault"),
    engines: {
      ctxguard: { role: "context-and-mcp-proxy", prefix_alignment: policy.prefix_alignment },
      agentshield: {
        role: "cow-command-sandbox",
        cow_enabled: policy.cow_enabled,
        allow_network: policy.sandbox_allow_network,
      },
      dbshield: {
        role: "sql-gateway-and-pii-masker",
        enforce_db_policy: policy.enforce_db_policy,
        max_result_rows: policy.max_result_rows,
      },
    },
    policy,
  };
}

export const SAMPLE_CTXGUARD_TOML = `[security]
redact_secrets = true
enforce_sandbox = true
shared_vault_enabled = true
default_max_tokens = 2000

[sandbox]
cow_enabled = true
sandbox_allow_network = false
allow_external_paths = false
denied_paths = [".env*", ".ssh", ".aws", "id_rsa", "credentials.json"]
blocked_commands = ["rm -rf /", "mkfs", "dd if=", "curl * | sh", "wget * | bash"]

[dbshield]
enforce_db_policy = true
max_result_rows = 500
blocked_sql_patterns = ["DROP DATABASE", "DROP TABLE", "TRUNCATE TABLE", "ALTER SYSTEM", "DELETE FROM * WHERE 1=1", "INTO OUTFILE"]
pii_mask_columns = ["ssn", "password_hash", "api_key", "secret", "token", "credit_card"]

[cache]
prefix_alignment = true
adaptive_budget = true
max_identical_failures = 5
max_session_tokens = 250000

[telemetry]
otel_endpoint = ""
price_per_million_input_usd = 3.00
price_per_million_cache_read_usd = 0.30
`;
