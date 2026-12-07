import fs from "node:fs";
import path from "node:path";

export interface CtxGuardPolicy {
  redact_secrets: boolean;
  enforce_sandbox: boolean;
  default_max_tokens: number;
  allow_external_paths: boolean;
  denied_paths: string[];
  blocked_commands: string[];
  prefix_alignment: boolean;
  adaptive_budget: boolean;
  max_identical_failures: number;
  max_session_tokens: number;
  price_per_million_input_usd: number;
  price_per_million_cache_read_usd: number;
  otel_endpoint?: string;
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

export function evaluateCommandPolicy(command: string, policy: CtxGuardPolicy): PolicyDecision {
  if (!policy.enforce_sandbox) return { allowed: true };

  const lower = command.trim().toLowerCase();
  for (const pattern of policy.blocked_commands) {
    const patLower = pattern.toLowerCase();
    const starIdx = patLower.indexOf("*");
    if (starIdx !== -1) {
      const left = patLower.slice(0, starIdx).trim();
      const right = patLower.slice(starIdx + 1).trim();
      const pos = lower.indexOf(left);
      if (pos !== -1 && lower.slice(pos + left.length).includes(right)) {
        return {
          allowed: false,
          rule: `sandbox.blocked_commands:${pattern}`,
          reason: `Blocked dangerous shell pattern '${pattern}'`,
        };
      }
    } else if (lower.includes(patLower)) {
      return {
        allowed: false,
        rule: `sandbox.blocked_commands:${pattern}`,
        reason: `Blocked dangerous shell pattern '${pattern}'`,
      };
    }
  }

  return { allowed: true };
}

export const SAMPLE_CTXGUARD_TOML = `[security]
redact_secrets = true
enforce_sandbox = true
default_max_tokens = 2000

[sandbox]
allow_external_paths = false
denied_paths = [".env*", ".ssh", ".aws", "id_rsa", "credentials.json"]
blocked_commands = ["rm -rf /", "mkfs", "dd if=", "curl * | sh", "wget * | bash"]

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
