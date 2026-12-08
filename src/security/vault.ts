import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { scanHighEntropySecrets } from "./dlp.js";
import { SECRET_RULES } from "./redact.js";

export interface VaultPseudonymizeResult {
  text: string;
  vault_tokens_created: number;
  redacted_types: string[];
}

interface SessionVaultStore {
  nextIndex: number;
  secretToToken: Map<string, string>;
  tokenToSecret: Map<string, string>;
}

const DEFAULT_VAULT_SECRET = "ctxguard-local-dev-hmac-key";

function deriveAesKey(secret: string): Buffer {
  return crypto.createHash("sha256").update(secret).digest();
}

/**
 * Session-scoped reversible secret pseudonym vault shared across ctxguard, AgentShield, and DBShield:
 * Swaps sensitive credentials/PII with `<<CTX_SECRET_N>>` toward the LLM, persists encrypted session maps
 * under `.ctxguard/vault/` when a workspace is bound, and re-hydrates strictly locally inside exec/DB calls.
 */
export class SessionSecretVault {
  private readonly sessions = new Map<string, SessionVaultStore>();
  private readonly vaultDir: string | null;
  private readonly key: Buffer;

  constructor(workspaceDir?: string, secret?: string) {
    this.vaultDir = workspaceDir ? path.join(workspaceDir, ".ctxguard", "vault") : null;
    this.key = deriveAesKey(secret ?? process.env.CTXGUARD_AUDIT_SECRET ?? DEFAULT_VAULT_SECRET);
  }

  private sessionFile(sessionId: string): string | null {
    if (!this.vaultDir) return null;
    const safe = sessionId.replace(/[^A-Za-z0-9_.-]/g, "_") || "default";
    return path.join(this.vaultDir, `${safe}.enc.json`);
  }

  private loadFromDisk(sessionId: string): SessionVaultStore | null {
    const file = this.sessionFile(sessionId);
    if (!file || !fs.existsSync(file)) return null;
    try {
      const payload = JSON.parse(fs.readFileSync(file, "utf-8")) as {
        iv: string;
        tag: string;
        data: string;
      };
      const decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        this.key,
        Buffer.from(payload.iv, "base64"),
      );
      decipher.setAuthTag(Buffer.from(payload.tag, "base64"));
      const plain = Buffer.concat([
        decipher.update(Buffer.from(payload.data, "base64")),
        decipher.final(),
      ]).toString("utf-8");
      const parsed = JSON.parse(plain) as {
        nextIndex: number;
        entries: Array<[string, string]>;
      };
      const secretToToken = new Map<string, string>(parsed.entries);
      const tokenToSecret = new Map<string, string>(parsed.entries.map(([sec, tok]) => [tok, sec]));
      return {
        nextIndex: parsed.nextIndex,
        secretToToken,
        tokenToSecret,
      };
    } catch {
      return null;
    }
  }

  private saveToDisk(sessionId: string, store: SessionVaultStore): void {
    const file = this.sessionFile(sessionId);
    if (!file) return;
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", this.key, iv);
    const body = JSON.stringify({
      nextIndex: store.nextIndex,
      entries: Array.from(store.secretToToken.entries()),
    });
    const encrypted = Buffer.concat([cipher.update(body, "utf-8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    fs.writeFileSync(
      file,
      JSON.stringify({
        iv: iv.toString("base64"),
        tag: tag.toString("base64"),
        data: encrypted.toString("base64"),
      }),
      "utf-8",
    );
  }

  private getStore(sessionId: string): SessionVaultStore {
    const sid = sessionId || "default";
    let store = this.sessions.get(sid);
    if (!store) {
      store = this.loadFromDisk(sid) ?? {
        nextIndex: 1,
        secretToToken: new Map(),
        tokenToSecret: new Map(),
      };
      this.sessions.set(sid, store);
    }
    return store;
  }

  private tokenForSecret(store: SessionVaultStore, rawSecret: string): string {
    const existing = store.secretToToken.get(rawSecret);
    if (existing) return existing;
    const token = `<<CTX_SECRET_${store.nextIndex}>>`;
    store.nextIndex += 1;
    store.secretToToken.set(rawSecret, token);
    store.tokenToSecret.set(token, rawSecret);
    return token;
  }

  /**
   * Swaps regex-matched & high-entropy credentials for reversible `<<CTX_SECRET_N>>` tokens.
   */
  pseudonymize(input: string, sessionId = "default"): VaultPseudonymizeResult {
    const sid = sessionId || "default";
    const store = this.getStore(sid);
    let current = input;
    let count = 0;
    const types = new Set<string>();

    for (const rule of SECRET_RULES) {
      rule.regex.lastIndex = 0;
      if (rule.kind === "bearer_auth_header") {
        current = current.replace(rule.regex, (_full, prefix: string, matched: string) => {
          const fullToken = matched || _full.slice(prefix.length);
          count += 1;
          types.add(rule.kind);
          return `${prefix}${this.tokenForSecret(store, fullToken)}`;
        });
      } else if (rule.kind === "db_uri_credentials") {
        current = current.replace(
          rule.regex,
          (_full, scheme: string, user: string, pass: string) => {
            count += 1;
            types.add(rule.kind);
            return `${scheme}://${user}:${this.tokenForSecret(store, pass)}@`;
          },
        );
      } else {
        current = current.replace(rule.regex, (matched) => {
          count += 1;
          types.add(rule.kind);
          return this.tokenForSecret(store, matched);
        });
      }
    }

    for (const hit of scanHighEntropySecrets(current)) {
      if (current.includes(hit.match)) {
        const tok = this.tokenForSecret(store, hit.match);
        current = current.split(hit.match).join(tok);
        count += 1;
        types.add(hit.kind);
      }
    }

    if (count > 0) {
      this.saveToDisk(sid, store);
    }

    return {
      text: current,
      vault_tokens_created: count,
      redacted_types: Array.from(types).sort(),
    };
  }

  /**
   * Mask configured PII columns + secret literals in DBShield result rows using session vault tokens.
   */
  maskDbRows<T extends Record<string, unknown>>(
    rows: T[],
    piiColumns: string[],
    sessionId = "default",
  ): { rows: T[]; masked_fields: number } {
    const sid = sessionId || "default";
    const store = this.getStore(sid);
    const colSet = new Set(piiColumns.map((c) => c.toLowerCase()));
    let masked = 0;

    const out = rows.map((row) => {
      const clone: Record<string, unknown> = { ...row };
      for (const [key, val] of Object.entries(clone)) {
        if (val === null || val === undefined) continue;
        if (colSet.has(key.toLowerCase())) {
          const strVal = String(val);
          if (strVal.length > 0 && !/^<<CTX_SECRET_\d+>>$/.test(strVal)) {
            clone[key] = this.tokenForSecret(store, strVal);
            masked += 1;
          }
        } else if (typeof val === "string") {
          const res = this.pseudonymize(val, sid);
          if (res.vault_tokens_created > 0) {
            clone[key] = res.text;
            masked += res.vault_tokens_created;
          }
        }
      }
      return clone as T;
    });

    if (masked > 0) {
      this.saveToDisk(sid, store);
    }
    return { rows: out, masked_fields: masked };
  }

  /**
   * Re-hydrates `<<CTX_SECRET_N>>` placeholders strictly for local AgentShield exec or DBShield queries.
   */
  rehydrateForExec(
    commandOrInput: string,
    sessionId = "default",
  ): {
    text: string;
    rehydrated_count: number;
  } {
    const store = this.getStore(sessionId || "default");
    let count = 0;
    const resolved = commandOrInput.replace(/<<CTX_SECRET_\d+>>/g, (tok) => {
      const real = store.tokenToSecret.get(tok);
      if (real !== undefined) {
        count += 1;
        return real;
      }
      return tok;
    });
    return { text: resolved, rehydrated_count: count };
  }

  clearSession(sessionId: string): void {
    this.sessions.delete(sessionId);
    const file = this.sessionFile(sessionId);
    if (file && fs.existsSync(file)) {
      fs.rmSync(file, { force: true });
    }
  }
}
