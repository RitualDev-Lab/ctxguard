import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

let cachedProcessSecret: string | null = null;

function getProcessEphemeralSecret(): string {
  if (!cachedProcessSecret) {
    cachedProcessSecret = crypto.randomBytes(32).toString("hex");
  }
  return cachedProcessSecret;
}

function readOrCreateSecretFile(secretFile: string): string | null {
  try {
    if (fs.existsSync(secretFile)) {
      const existing = fs.readFileSync(secretFile, "utf-8").trim();
      if (existing.length > 0) return existing;
    }

    fs.mkdirSync(path.dirname(secretFile), { recursive: true, mode: 0o700 });
    const generated = crypto.randomBytes(32).toString("hex");
    try {
      fs.writeFileSync(secretFile, `${generated}\n`, {
        encoding: "utf-8",
        mode: 0o600,
        flag: "wx",
      });
      return generated;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "EEXIST" && fs.existsSync(secretFile)) {
        const winner = fs.readFileSync(secretFile, "utf-8").trim();
        if (winner.length > 0) return winner;
      }
      return generated;
    }
  } catch {
    return null;
  }
}

/**
 * Resolves a CSPRNG secret scoped to a user install (`~/.ctxguard/.secret`),
 * with optional domain separation so callers never share a hardcoded literal key.
 */
export function resolveInstallSecret(envVar = "CTXGUARD_AUDIT_SECRET", domain = "default"): string {
  const fromEnv = process.env[envVar]?.trim();
  if (fromEnv) return fromEnv;

  const homeBase = process.env.CTXGUARD_HOME?.trim() || path.join(os.homedir(), ".ctxguard");
  const master =
    readOrCreateSecretFile(path.join(homeBase, ".secret")) ?? getProcessEphemeralSecret();
  if (domain === "default") return master;
  return crypto.createHmac("sha256", master).update(domain).digest("hex");
}

/**
 * Resolves a per-workspace CSPRNG secret from explicit override, env var,
 * or `.ctxguard/.secret` (mode 0600), falling back to install/ephemeral CSPRNG key.
 */
export function resolveWorkspaceSecret(
  workspaceDir?: string,
  explicitSecret?: string,
  envVar = "CTXGUARD_AUDIT_SECRET",
): string {
  const explicit = explicitSecret?.trim();
  if (explicit) return explicit;

  const fromEnv = process.env[envVar]?.trim();
  if (fromEnv) return fromEnv;

  if (workspaceDir) {
    const wsSecret = readOrCreateSecretFile(path.join(workspaceDir, ".ctxguard", ".secret"));
    if (wsSecret) return wsSecret;
  }

  return resolveInstallSecret(envVar, "default");
}

/**
 * Constant-time comparison for lowercase/uppercase hex HMAC digests.
 */
export function timingSafeEqualHex(expectedHex: string, actualHex: string): boolean {
  if (
    typeof expectedHex !== "string" ||
    typeof actualHex !== "string" ||
    expectedHex.length === 0 ||
    expectedHex.length !== actualHex.length ||
    expectedHex.length % 2 !== 0 ||
    !/^[0-9a-fA-F]+$/.test(expectedHex) ||
    !/^[0-9a-fA-F]+$/.test(actualHex)
  ) {
    return false;
  }
  const a = Buffer.from(expectedHex.toLowerCase(), "hex");
  const b = Buffer.from(actualHex.toLowerCase(), "hex");
  return a.length > 0 && a.length === b.length && crypto.timingSafeEqual(a, b);
}
