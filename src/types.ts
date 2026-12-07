export interface OptimizeResult {
  output: string;
  raw_tokens: number;
  kept_tokens: number;
  saved_tokens: number;
  reduction_pct: number;
  mode: string;
  cache_hit: boolean;
  redactions_count?: number;
  redacted_types?: string[];
  backend?: "rust" | "ts-fallback";
}

export interface ReadFileOptions {
  sessionId?: string;
  userId?: string;
  startLine?: number;
  endLine?: number;
  maxTokens?: number;
  full?: boolean;
  redactSecrets?: boolean;
}

export interface CompactOptions {
  maxTokens?: number;
  mode?: "auto" | "log" | "json" | "code";
  filenameHint?: string;
  userId?: string;
}

export interface SavingsEvent {
  timestamp: string;
  user_id?: string;
  command: string;
  mode: string;
  backend: "rust" | "ts-fallback";
  raw_tokens: number;
  kept_tokens: number;
  saved_tokens: number;
  reduction_pct: number;
  cache_hit: boolean;
  redactions_count?: number;
  estimated_usd_saved?: number;
}

export interface UserSavingsBreakdown {
  user_id: string;
  events: number;
  raw_tokens: number;
  kept_tokens: number;
  saved_tokens: number;
  estimated_usd_saved: number;
}

export interface StatsSummary {
  total_events: number;
  total_raw_tokens: number;
  total_kept_tokens: number;
  total_saved_tokens: number;
  overall_reduction_pct: number;
  cache_hits: number;
  total_redactions: number;
  estimated_usd_saved: number;
  by_user: UserSavingsBreakdown[];
  recent: SavingsEvent[];
}
