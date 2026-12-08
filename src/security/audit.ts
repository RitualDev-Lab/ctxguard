import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { resolveWorkspaceSecret, timingSafeEqualHex } from "./secret.js";

export type AuditSource = "ctxguard" | "agentshield" | "dbshield" | string;

export interface AuditEntry {
  seq: number;
  timestamp: string;
  actor: string;
  session_id: string;
  source?: AuditSource;
  trace_id?: string;
  action: string;
  target: string;
  decision: "allow" | "deny";
  redactions_count: number;
  raw_tokens: number;
  kept_tokens: number;
  prev_hash: string;
  entry_hmac: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  total_entries: number;
  broken_seq?: number;
  reason?: string;
}

const GENESIS_HASH = "0".repeat(64);

function computeHmac(secret: string, fields: Omit<AuditEntry, "entry_hmac">): string {
  const parts: Array<string | number> = [
    fields.seq,
    fields.timestamp,
    fields.actor,
    fields.session_id,
    fields.action,
    fields.target,
    fields.decision,
    fields.redactions_count,
    fields.raw_tokens,
    fields.kept_tokens,
    fields.prev_hash,
  ];
  if (fields.source !== undefined) {
    parts.push(fields.source);
  }
  if (fields.trace_id !== undefined) {
    parts.push(fields.trace_id);
  }
  return crypto.createHmac("sha256", secret).update(parts.join("|")).digest("hex");
}

/**
 * Append-only HMAC-SHA256 hash-chained audit ledger in `.ctxguard/audit.jsonl`.
 */
export class HmacAuditLedger {
  public readonly filePath: string;
  private readonly secret: string;

  constructor(workspaceDir = process.cwd(), secret?: string) {
    this.filePath = path.join(workspaceDir, ".ctxguard", "audit.jsonl");
    this.secret = resolveWorkspaceSecret(workspaceDir, secret, "CTXGUARD_AUDIT_SECRET");
  }

  private readEntries(): AuditEntry[] {
    if (!fs.existsSync(this.filePath)) return [];
    const lines = fs
      .readFileSync(this.filePath, "utf-8")
      .split(/\r?\n/)
      .filter((l) => l.trim().length > 0);
    return lines.map((line) => JSON.parse(line) as AuditEntry);
  }

  append(input: {
    actor?: string;
    session_id?: string;
    source?: AuditSource;
    trace_id?: string;
    action: string;
    target: string;
    decision: "allow" | "deny";
    redactions_count: number;
    raw_tokens: number;
    kept_tokens: number;
  }): AuditEntry {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    const existing = this.readEntries();
    const last = existing[existing.length - 1];
    const seq = last ? last.seq + 1 : 1;
    const prev_hash = last ? last.entry_hmac : GENESIS_HASH;

    const unsigned: Omit<AuditEntry, "entry_hmac"> = {
      seq,
      timestamp: new Date().toISOString(),
      actor: input.actor ?? process.env.USER ?? process.env.USERNAME ?? "local-user",
      session_id: input.session_id ?? "default",
      ...(input.source ? { source: input.source } : {}),
      ...(input.trace_id ? { trace_id: input.trace_id } : {}),
      action: input.action,
      target: input.target,
      decision: input.decision,
      redactions_count: input.redactions_count,
      raw_tokens: input.raw_tokens,
      kept_tokens: input.kept_tokens,
      prev_hash,
    };

    const entry: AuditEntry = {
      ...unsigned,
      entry_hmac: computeHmac(this.secret, unsigned),
    };
    fs.appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, "utf-8");
    return entry;
  }

  verify(): AuditVerifyResult {
    const entries = this.readEntries();
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < entries.length; i += 1) {
      const entry = entries[i];
      if (entry.seq !== i + 1) {
        return {
          valid: false,
          total_entries: entries.length,
          broken_seq: entry.seq,
          reason: `Sequence mismatch at index ${i}: expected ${i + 1}, got ${entry.seq}`,
        };
      }
      if (entry.prev_hash !== expectedPrev) {
        return {
          valid: false,
          total_entries: entries.length,
          broken_seq: entry.seq,
          reason: "prev_hash chain broken",
        };
      }
      const { entry_hmac, ...unsigned } = entry;
      const expectedMac = computeHmac(this.secret, unsigned);
      if (!timingSafeEqualHex(expectedMac, entry_hmac)) {
        return {
          valid: false,
          total_entries: entries.length,
          broken_seq: entry.seq,
          reason: "HMAC signature mismatch (entry tampered)",
        };
      }
      expectedPrev = entry_hmac;
    }

    return {
      valid: true,
      total_entries: entries.length,
    };
  }

  summarizeBySource(): Record<string, { total: number; denied: number; redactions: number }> {
    const out: Record<string, { total: number; denied: number; redactions: number }> = {};
    for (const entry of this.readEntries()) {
      const src = entry.source ?? "ctxguard";
      const cur = out[src] ?? { total: 0, denied: 0, redactions: 0 };
      cur.total += 1;
      if (entry.decision === "deny") cur.denied += 1;
      cur.redactions += entry.redactions_count;
      out[src] = cur;
    }
    return out;
  }
}
