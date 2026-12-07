import fs from "node:fs";
import path from "node:path";

export interface CircuitBreakerCheck {
  tripped: boolean;
  reason?: string;
  failure_count: number;
  session_tokens: number;
  signature: string;
}

interface SessionCircuitState {
  session_tokens: number;
  consecutive_same_failure: number;
  last_signature: string;
}

const VOLATILE_RE =
  /(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b\d+(?:\.\d+)?(?:ms|s)\b)/gi;

/**
 * Computes a deterministic failure signature ignoring timestamps, UUIDs, and timings.
 */
export function buildFailureSignature(command: string, output: string): string {
  const errLines = output
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => /error|fail|exception|panic|assert|cannot find|ts\d{4}/i.test(l))
    .slice(0, 3)
    .map((l) => l.replace(VOLATILE_RE, "<V>"));
  const head = errLines.length > 0 ? errLines.join(" | ") : output.slice(0, 160).trim();
  return `${command.trim().replace(/\s+/g, " ")}::${head}`;
}

/**
 * Persistent per-session Token Budget & Retry-Loop Circuit Breaker.
 * Stops runaway identical failing test loops and runaway token spend before burning $20+ in cache reads.
 */
export class SessionCircuitBreaker {
  private readonly statePath: string;
  private states: Record<string, SessionCircuitState> = {};

  constructor(workspaceDir = process.cwd()) {
    this.statePath = path.join(workspaceDir, ".ctxguard", "circuit.json");
    this.load();
  }

  private load(): void {
    try {
      if (fs.existsSync(this.statePath)) {
        this.states = JSON.parse(fs.readFileSync(this.statePath, "utf-8")) as Record<
          string,
          SessionCircuitState
        >;
      }
    } catch {
      this.states = {};
    }
  }

  private save(): void {
    try {
      fs.mkdirSync(path.dirname(this.statePath), { recursive: true });
      fs.writeFileSync(this.statePath, JSON.stringify(this.states, null, 2), "utf-8");
    } catch {
      // Circuit persistence failures must never crash caller.
    }
  }

  private getState(sessionId: string): SessionCircuitState {
    const sid = sessionId || "default";
    if (!this.states[sid]) {
      this.states[sid] = {
        session_tokens: 0,
        consecutive_same_failure: 0,
        last_signature: "",
      };
    }
    return this.states[sid];
  }

  canExecuteCommand(
    sessionId: string,
    command: string,
    maxIdenticalFailures = 5,
    maxSessionTokens = 250000,
  ): CircuitBreakerCheck {
    const st = this.getState(sessionId);
    if (st.session_tokens >= maxSessionTokens) {
      return {
        tripped: true,
        reason: `Session token budget exceeded (${st.session_tokens.toLocaleString()} >= ${maxSessionTokens.toLocaleString()} tokens). Escalate or open a fresh session.`,
        failure_count: st.consecutive_same_failure,
        session_tokens: st.session_tokens,
        signature: st.last_signature,
      };
    }

    const normalizedCmdPrefix = `${command.trim().replace(/\s+/g, " ")}::`;
    if (
      st.consecutive_same_failure >= maxIdenticalFailures &&
      st.last_signature.startsWith(normalizedCmdPrefix)
    ) {
      return {
        tripped: true,
        reason: `Retry-loop circuit breaker tripped: '${command}' failed ${st.consecutive_same_failure} consecutive times with identical error signature (${st.last_signature.slice(normalizedCmdPrefix.length)}). Escalating instead of burning cache-read tokens.`,
        failure_count: st.consecutive_same_failure,
        session_tokens: st.session_tokens,
        signature: st.last_signature,
      };
    }

    return {
      tripped: false,
      failure_count: st.consecutive_same_failure,
      session_tokens: st.session_tokens,
      signature: st.last_signature,
    };
  }

  recordCommandOutcome(
    sessionId: string,
    command: string,
    exitCode: number,
    output: string,
    keptTokens: number,
    maxIdenticalFailures = 5,
    maxSessionTokens = 250000,
  ): CircuitBreakerCheck {
    const st = this.getState(sessionId);
    st.session_tokens += Math.max(0, keptTokens);

    if (exitCode === 0) {
      st.consecutive_same_failure = 0;
      st.last_signature = "";
    } else {
      const sig = buildFailureSignature(command, output);
      if (sig === st.last_signature) {
        st.consecutive_same_failure += 1;
      } else {
        st.last_signature = sig;
        st.consecutive_same_failure = 1;
      }
    }
    this.save();

    const trippedLoop = st.consecutive_same_failure >= maxIdenticalFailures;
    const trippedTokens = st.session_tokens >= maxSessionTokens;
    return {
      tripped: trippedLoop || trippedTokens,
      reason: trippedLoop
        ? `Retry-loop circuit breaker tripped after ${st.consecutive_same_failure} identical failures (${st.last_signature})`
        : trippedTokens
          ? `Session token ceiling reached (${st.session_tokens} >= ${maxSessionTokens})`
          : undefined,
      failure_count: st.consecutive_same_failure,
      session_tokens: st.session_tokens,
      signature: st.last_signature,
    };
  }

  recordTokens(sessionId: string, tokens: number): void {
    const st = this.getState(sessionId);
    st.session_tokens += Math.max(0, tokens);
    this.save();
  }

  reset(sessionId?: string): void {
    if (sessionId) {
      delete this.states[sessionId];
    } else {
      this.states = {};
    }
    this.save();
  }
}
