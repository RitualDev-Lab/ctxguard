pub mod ast;
pub mod audit;
pub mod diff_cache;
pub mod json_fold;
pub mod log_compact;
pub mod policy;
pub mod redact;
pub mod tokenizer;

use ast::{outline_code, AstLanguage, SkeletonOptions};
use diff_cache::{DiffCacheOutcome, SessionDiffCache};
use json_fold::{fold_json_str, JsonFoldOptions};
use log_compact::{compact_log, LogCompactionOptions};
use redact::redact_secrets;
use serde::{Deserialize, Serialize};
use tokenizer::{count_tokens, enforce_token_budget, TokenizerEncoding};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptimizeResponse {
    pub output: String,
    pub raw_tokens: usize,
    pub kept_tokens: usize,
    pub saved_tokens: usize,
    pub reduction_pct: f64,
    pub mode: String,
    pub cache_hit: bool,
    pub redactions_count: usize,
    pub redacted_types: Vec<String>,
}

impl OptimizeResponse {
    pub fn from_texts(
        raw: &str,
        optimized: String,
        mode: &str,
        cache_hit: bool,
        redactions_count: usize,
        redacted_types: Vec<String>,
        encoding: TokenizerEncoding,
    ) -> Self {
        let raw_tokens = count_tokens(raw, encoding);
        let kept_tokens = count_tokens(&optimized, encoding);
        let saved_tokens = raw_tokens.saturating_sub(kept_tokens);
        let reduction_pct = if raw_tokens == 0 {
            0.0
        } else {
            ((saved_tokens as f64 / raw_tokens as f64) * 1000.0).round() / 10.0
        };
        Self {
            output: optimized,
            raw_tokens,
            kept_tokens,
            saved_tokens,
            reduction_pct,
            mode: mode.to_string(),
            cache_hit,
            redactions_count,
            redacted_types,
        }
    }
}

/// High-level optimization pipeline backed by Tree-sitter, tiktoken-rs, secret redaction,
/// log compaction, and session diff caching.
pub struct ContextEngine {
    pub diff_cache: SessionDiffCache,
    pub encoding: TokenizerEncoding,
}

impl Default for ContextEngine {
    fn default() -> Self {
        Self {
            diff_cache: SessionDiffCache::new(),
            encoding: TokenizerEncoding::O200kBase,
        }
    }
}

impl ContextEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn optimize_file_read(
        &self,
        session_id: &str,
        path: &str,
        content: &str,
        start_line: Option<usize>,
        end_line: Option<usize>,
        max_tokens: Option<usize>,
        full: bool,
    ) -> OptimizeResponse {
        // Pre-ingestion secret redaction before touching AST or diff cache.
        let red = redact_secrets(content);
        let clean_content = red.text;

        if start_line.is_some() || end_line.is_some() {
            let lines: Vec<&str> = clean_content.lines().collect();
            let start = start_line.unwrap_or(1).max(1);
            let end = end_line.unwrap_or(lines.len()).min(lines.len());
            let slice = if start <= end && !lines.is_empty() {
                lines[start - 1..end]
                    .iter()
                    .enumerate()
                    .map(|(i, l)| format!("{:>4} | {l}", start + i))
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                String::new()
            };
            let (final_out, _, _, _) = match max_tokens {
                Some(cap) => enforce_token_budget(&slice, cap, self.encoding),
                None => (slice.clone(), 0, 0, false),
            };
            return OptimizeResponse::from_texts(
                content,
                final_out,
                "span",
                false,
                red.redactions_count,
                red.redacted_types,
                self.encoding,
            );
        }

        match self.diff_cache.check_and_update(session_id, path, &clean_content) {
            DiffCacheOutcome::Unchanged { stub, .. } => {
                return OptimizeResponse::from_texts(
                    content,
                    stub,
                    "diff_unchanged",
                    true,
                    red.redactions_count,
                    red.redacted_types,
                    self.encoding,
                );
            }
            DiffCacheOutcome::Delta { diff, .. } if !full => {
                let final_out = match max_tokens {
                    Some(cap) => enforce_token_budget(&diff, cap, self.encoding).0,
                    None => diff,
                };
                return OptimizeResponse::from_texts(
                    content,
                    final_out,
                    "diff_delta",
                    true,
                    red.redactions_count,
                    red.redacted_types,
                    self.encoding,
                );
            }
            _ => {}
        }

        let transformed = if !full {
            if let Some(lang) = AstLanguage::from_hint(path) {
                outline_code(&clean_content, lang, &SkeletonOptions::default())
                    .unwrap_or_else(|_| clean_content.clone())
            } else if path.ends_with(".json") {
                fold_json_str(&clean_content, &JsonFoldOptions::default())
                    .unwrap_or_else(|_| clean_content.clone())
            } else {
                clean_content.clone()
            }
        } else {
            clean_content.clone()
        };

        let final_out = match max_tokens {
            Some(cap) => enforce_token_budget(&transformed, cap, self.encoding).0,
            None => transformed,
        };
        let mode = if full {
            "full"
        } else if AstLanguage::from_hint(path).is_some() {
            "ast_skeleton"
        } else if path.ends_with(".json") {
            "json_fold"
        } else {
            "passthrough"
        };

        OptimizeResponse::from_texts(
            content,
            final_out,
            mode,
            false,
            red.redactions_count,
            red.redacted_types,
            self.encoding,
        )
    }

    pub fn optimize_log(&self, raw: &str, max_tokens: Option<usize>) -> OptimizeResponse {
        let red = redact_secrets(raw);
        let compacted = compact_log(&red.text, &LogCompactionOptions::default());
        let final_out = match max_tokens {
            Some(cap) => enforce_token_budget(&compacted, cap, self.encoding).0,
            None => compacted,
        };
        OptimizeResponse::from_texts(
            raw,
            final_out,
            "log_compact",
            false,
            red.redactions_count,
            red.redacted_types,
            self.encoding,
        )
    }

    pub fn optimize_json(&self, raw: &str, max_tokens: Option<usize>) -> OptimizeResponse {
        let red = redact_secrets(raw);
        let folded = fold_json_str(&red.text, &JsonFoldOptions::default())
            .unwrap_or_else(|_| compact_log(&red.text, &LogCompactionOptions::default()));
        let final_out = match max_tokens {
            Some(cap) => enforce_token_budget(&folded, cap, self.encoding).0,
            None => folded,
        };
        OptimizeResponse::from_texts(
            raw,
            final_out,
            "json_fold",
            false,
            red.redactions_count,
            red.redacted_types,
            self.encoding,
        )
    }
}
