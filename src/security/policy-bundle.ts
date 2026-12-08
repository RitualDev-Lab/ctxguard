import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { parsePolicyToml } from "./policy.js";
import { resolveInstallSecret, timingSafeEqualHex } from "./secret.js";

export interface SignedPolicyBundle {
  version: number;
  org: string;
  team?: string;
  scim_group?: string;
  issued_at: string;
  policy_toml: string;
  sha256: string;
  hmac_signature: string;
}

function canonicalBundleInput(
  version: number,
  org: string,
  issuedAt: string,
  sha256Hex: string,
): string {
  return `${version}|${org}|${issuedAt}|${sha256Hex}`;
}

export function signPolicyBundle(
  policyToml: string,
  org = "ritualdev-lab",
  secret = resolveInstallSecret("CTXGUARD_POLICY_SECRET", "policy-bundle"),
  scope?: { team?: string; scim_group?: string },
): SignedPolicyBundle {
  const version = 1;
  const issued_at = new Date().toISOString();
  const sha256 = crypto.createHash("sha256").update(policyToml, "utf-8").digest("hex");
  const hmac_signature = crypto
    .createHmac("sha256", secret)
    .update(canonicalBundleInput(version, org, issued_at, sha256))
    .digest("hex");
  return {
    version,
    org,
    ...(scope?.team ? { team: scope.team } : {}),
    ...(scope?.scim_group ? { scim_group: scope.scim_group } : {}),
    issued_at,
    policy_toml: policyToml,
    sha256,
    hmac_signature,
  };
}

export function verifyPolicyBundle(
  bundle: SignedPolicyBundle,
  secret = resolveInstallSecret("CTXGUARD_POLICY_SECRET", "policy-bundle"),
): { valid: boolean; reason?: string } {
  const actualSha = crypto.createHash("sha256").update(bundle.policy_toml, "utf-8").digest("hex");
  if (actualSha !== bundle.sha256) {
    return { valid: false, reason: "Policy TOML SHA-256 checksum mismatch" };
  }
  const expectedSig = crypto
    .createHmac("sha256", secret)
    .update(canonicalBundleInput(bundle.version, bundle.org, bundle.issued_at, bundle.sha256))
    .digest("hex");
  if (!timingSafeEqualHex(expectedSig, bundle.hmac_signature)) {
    return { valid: false, reason: "Policy bundle HMAC signature verification failed" };
  }
  return { valid: true };
}

export function applySignedPolicyBundle(
  workspaceDir: string,
  bundle: SignedPolicyBundle,
  secret?: string,
): { policyPath: string } {
  const check = verifyPolicyBundle(bundle, secret);
  if (!check.valid) {
    throw new Error(check.reason ?? "Invalid signed policy bundle");
  }
  // Validate TOML syntax before persisting.
  parsePolicyToml(bundle.policy_toml);
  const policyPath = path.join(workspaceDir, "ctxguard.toml");
  fs.writeFileSync(policyPath, bundle.policy_toml, "utf-8");
  return { policyPath };
}

export async function fetchAndApplyPolicyBundle(
  bundleUrl: string,
  workspaceDir: string,
  secret?: string,
): Promise<{ policyPath: string; org: string; sha256: string }> {
  const res = await fetch(bundleUrl, { signal: AbortSignal.timeout(5000) });
  if (!res.ok) {
    throw new Error(`Failed fetching remote policy bundle (${res.status})`);
  }
  const bundle = (await res.json()) as SignedPolicyBundle;
  const { policyPath } = applySignedPolicyBundle(workspaceDir, bundle, secret);
  return { policyPath, org: bundle.org, sha256: bundle.sha256 };
}
