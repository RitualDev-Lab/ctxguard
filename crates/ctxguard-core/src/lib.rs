pub mod ast;
pub mod audit;
pub mod diagnostics;
pub mod diff_cache;
pub mod dlp;
pub mod json_fold;
pub mod log_compact;
pub mod policy;
pub mod redact;
pub mod semantic_index;
pub mod tokenizer;

use std::collections::HashMap;
use std::sync::Mutex;
use ast::{outline_code, AstLanguage, SkeletonOptions};
use diagnostics::{
    group_compiler_diagnostics, looks_like_diagnostics, looks_like_git_diff, slice_semantic_git_diff,
};
use diff_cache::{DiffCacheOutcome, SessionDiffCache};
use dlp::inspect_and_sanitize_prompt_injection;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_budget: Option<usize>,
}

/// Phase 4 Adaptive Token Budgeting by session turn depth.
/// Tightens caps smoothly as sessions grow deeper while keeping prior turns immutable.
pub fn adaptive_token_budget(turn: usize, explicit_cap: Option<usize>) -> usize {
    let tier_cap = match turn {
        0..=5 => 4000,
        6..=15 => 2000,
        16..=25 => 1200,
        _ => 800,
    };
    explicit_cap.map_or(tier_cap, |c| c.min(tier_cap))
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
            turn: None,
            applied_budget: None,
        }
    }

    pub fn with_turn_budget(mut self, turn: Option<usize>, applied_budget: Option<usize>) -> Self {
        self.turn = turn;
        self.applied_budget = applied_budget;
        self
    }
}

/// High-level optimization pipeline backed by Tree-sitter, tiktoken-rs, secret redaction,
/// adaptive turn budgeting, log compaction, and session diff caching.
pub struct ContextEngine {
    pub diff_cache: SessionDiffCache,
    pub encoding: TokenizerEncoding,
    session_turns: Mutex<HashMap<String, usize>>,
}

impl Default for ContextEngine {
    fn default() -> Self {
        Self {
            diff_cache: SessionDiffCache::new(),
            encoding: TokenizerEncoding::O200kBase,
            session_turns: Mutex::new(HashMap::new()),
        }
    }
}

impl ContextEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next_session_turn(&self, session_id: &str, explicit_turn: Option<usize>) -> usize {
        if let Some(t) = explicit_turn {
            return t.max(1);
        }
        let mut guard = self.session_turns.lock().expect("turn lock");
        let entry = guard.entry(session_id.to_string()).or_insert(0);
        *entry += 1;
        *entry
    }

    pub fn resolve_budget(
        &self,
        session_id: &str,
        explicit_cap: Option<usize>,
        turn: Option<usize>,
        adaptive: bool,
    ) -> (Option<usize>, Option<usize>) {
        if !adaptive && turn.is_none() {
            return (explicit_cap, None);
        }
        let current_turn = self.next_session_turn(session_id, turn);
        let cap = adaptive_token_budget(current_turn, explicit_cap);
        (Some(cap), Some(current_turn))
    }

    #[allow(clippy::too_many_arguments)]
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
        self.optimize_file_read_with_turn(
            session_id, path, content, start_line, end_line, max_tokens, full, None, false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn optimize_file_read_with_turn(
        &self,
        session_id: &str,
        path: &str,
        content: &str,
        start_line: Option<usize>,
        end_line: Option<usize>,
        max_tokens: Option<usize>,
        full: bool,
        turn: Option<usize>,
        adaptive: bool,
    ) -> OptimizeResponse {
        let (effective_cap, resolved_turn) =
            self.resolve_budget(session_id, max_tokens, turn, adaptive);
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
            let (final_out, _, _, _) = match effective_cap {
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
            )
            .with_turn_budget(resolved_turn, effective_cap);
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
                )
                .with_turn_budget(resolved_turn, effective_cap);
            }
            DiffCacheOutcome::Delta { diff, .. } if !full => {
                let final_out = match effective_cap {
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
                )
                .with_turn_budget(resolved_turn, effective_cap);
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

        let final_out = match effective_cap {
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
        .with_turn_budget(resolved_turn, effective_cap)
    }

    pub fn optimize_log(&self, raw: &str, max_tokens: Option<usize>) -> OptimizeResponse {
        self.optimize_log_with_turn("default", raw, max_tokens, None, false)
    }

    pub fn optimize_log_with_turn(
        &self,
        session_id: &str,
        raw: &str,
        max_tokens: Option<usize>,
        turn: Option<usize>,
        adaptive: bool,
    ) -> OptimizeResponse {
        let (effective_cap, resolved_turn) =
            self.resolve_budget(session_id, max_tokens, turn, adaptive);
        let red = redact_secrets(raw);
        let fw = inspect_and_sanitize_prompt_injection(&red.text);
        let (compacted, mode) = if looks_like_git_diff(&fw.text) {
            (slice_semantic_git_diff(&fw.text), "semantic_diff")
        } else if looks_like_diagnostics(&fw.text) {
            (group_compiler_diagnostics(&fw.text), "diagnostics_group")
        } else {
            (
                compact_log(&fw.text, &LogCompactionOptions::default()),
                "log_compact",
            )
        };
        let final_out = match effective_cap {
            Some(cap) => enforce_token_budget(&compacted, cap, self.encoding).0,
            None => compacted,
        };
        OptimizeResponse::from_texts(
            raw,
            final_out,
            mode,
            false,
            red.redactions_count,
            red.redacted_types,
            self.encoding,
        )
        .with_turn_budget(resolved_turn, effective_cap)
    }

    pub fn optimize_json(&self, raw: &str, max_tokens: Option<usize>) -> OptimizeResponse {
        self.optimize_json_with_turn("default", raw, max_tokens, None, false)
    }

    pub fn optimize_json_with_turn(
        &self,
        session_id: &str,
        raw: &str,
        max_tokens: Option<usize>,
        turn: Option<usize>,
        adaptive: bool,
    ) -> OptimizeResponse {
        let (effective_cap, resolved_turn) =
            self.resolve_budget(session_id, max_tokens, turn, adaptive);
        let red = redact_secrets(raw);
        let folded = fold_json_str(&red.text, &JsonFoldOptions::default())
            .unwrap_or_else(|_| compact_log(&red.text, &LogCompactionOptions::default()));
        let final_out = match effective_cap {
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
        .with_turn_budget(resolved_turn, effective_cap)
    }
}

#[cfg(test)]
mod adaptive_tests {
    use super::*;

    #[test]
    fn adaptive_budget_tightens_by_turn_depth() {
        assert_eq!(adaptive_token_budget(1, None), 4000);
        assert_eq!(adaptive_token_budget(5, None), 4000);
        assert_eq!(adaptive_token_budget(10, None), 2000);
        assert_eq!(adaptive_token_budget(20, None), 1200);
        assert_eq!(adaptive_token_budget(30, None), 800);
        assert_eq!(adaptive_token_budget(30, Some(500)), 500);
        assert_eq!(adaptive_token_budget(30, Some(3000)), 800);
    }
}
