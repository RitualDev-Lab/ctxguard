export interface OptimizeResult {
  output: string;
  raw_tokens: number;
  kept_tokens: number;
  saved_tokens: number;
  reduction_pct: number;
  mode: string;
  cache_hit: boolean;
  backend?: "rust" | "ts-fallback";
}

export interface ReadFileOptions {
  sessionId?: string;
  startLine?: number;
  endLine?: number;
  maxTokens?: number;
  full?: boolean;
}

export interface CompactOptions {
  maxTokens?: number;
  mode?: "auto" | "log" | "json" | "code";
  filenameHint?: string;
}

export interface SavingsEvent {
  timestamp: string;
  command: string;
  mode: string;
  backend: "rust" | "ts-fallback";
  raw_tokens: number;
  kept_tokens: number;
  saved_tokens: number;
  reduction_pct: number;
  cache_hit: boolean;
}

export interface StatsSummary {
  total_events: number;
  total_raw_tokens: number;
  total_kept_tokens: number;
  total_saved_tokens: number;
  overall_reduction_pct: number;
  cache_hits: number;
  recent: SavingsEvent[];
}
