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
  turn?: number;
  applied_budget?: number;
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
  turn?: number;
  adaptiveBudget?: boolean;
}

export interface CompactOptions {
  maxTokens?: number;
  mode?: "auto" | "log" | "json" | "code" | "diff" | "diagnostics";
  filenameHint?: string;
  userId?: string;
  sessionId?: string;
  turn?: number;
  adaptiveBudget?: boolean;
}

export interface SavingsEvent {
  timestamp: string;
  tenant_id?: string;
  user_id?: string;
  session_id?: string;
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
  provider_input_tokens?: number;
  provider_output_tokens?: number;
  provider_cache_read_tokens?: number;
  provider_cache_creation_tokens?: number;
  cache_miss_reason?: string;
}

export interface UserSavingsBreakdown {
  user_id: string;
  events: number;
  raw_tokens: number;
  kept_tokens: number;
  saved_tokens: number;
  estimated_usd_saved: number;
  provider_cache_read_tokens: number;
  provider_cache_creation_tokens: number;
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
  provider_cache_read_tokens: number;
  provider_cache_creation_tokens: number;
  provider_input_tokens: number;
  provider_output_tokens: number;
  cache_hit_ratio_pct: number;
  by_user: UserSavingsBreakdown[];
  recent: SavingsEvent[];
}
