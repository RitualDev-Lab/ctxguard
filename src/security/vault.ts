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

/**
 * Session-scoped reversible secret pseudonym vault:
 * Replaces sensitive credentials with `<<CTX_SECRET_N>>` toward the LLM,
 * and re-hydrates real secrets strictly locally inside `ctx_exec` when commands need credentials.
 */
export class SessionSecretVault {
  private readonly sessions = new Map<string, SessionVaultStore>();

  private getStore(sessionId: string): SessionVaultStore {
    const sid = sessionId || "default";
    let store = this.sessions.get(sid);
    if (!store) {
      store = {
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
    const store = this.getStore(sessionId);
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

    return {
      text: current,
      vault_tokens_created: count,
      redacted_types: Array.from(types).sort(),
    };
  }

  /**
   * Re-hydrates `<<CTX_SECRET_N>>` placeholders strictly for local shell execution.
   */
  rehydrateForExec(
    commandOrInput: string,
    sessionId = "default",
  ): {
    text: string;
    rehydrated_count: number;
  } {
    const store = this.getStore(sessionId);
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
  }
}
