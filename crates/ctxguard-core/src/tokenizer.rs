use serde::{Deserialize, Serialize};
use tiktoken_rs::{cl100k_base_singleton, o200k_base_singleton, CoreBPE};

/// Supported BPE tokenizer encodings for token-aware budgeting.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TokenizerEncoding {
    #[default]
    O200kBase,
    Cl100kBase,
}

fn resolve_bpe(encoding: TokenizerEncoding) -> &'static CoreBPE {
    match encoding {
        TokenizerEncoding::O200kBase => o200k_base_singleton(),
        TokenizerEncoding::Cl100kBase => cl100k_base_singleton(),
    }
}

/// Count exact BPE tokens using tiktoken-rs.
pub fn count_tokens(text: &str, encoding: TokenizerEncoding) -> usize {
    if text.is_empty() {
        return 0;
    }
    resolve_bpe(encoding).encode_ordinary(text).len()
}

/// Truncate text deterministically to fit within `max_tokens`, retaining a head and
/// failure-biased tail slice separated by an explicit omission marker.
pub fn enforce_token_budget(
    text: &str,
    max_tokens: usize,
    encoding: TokenizerEncoding,
) -> (String, usize, usize, bool) {
    let bpe = resolve_bpe(encoding);
    let tokens = bpe.encode_ordinary(text);
    let raw_tokens = tokens.len();

    if max_tokens == 0 || raw_tokens <= max_tokens {
        return (text.to_string(), raw_tokens, raw_tokens, false);
    }

    if max_tokens < 32 {
        let truncated = bpe
            .decode(tokens[..max_tokens].to_vec())
            .unwrap_or_else(|_| text.chars().take(max_tokens * 3).collect());
        let kept_tokens = count_tokens(&truncated, encoding);
        return (truncated, raw_tokens, kept_tokens, true);
    }

    // Reserve ~16 tokens for the marker, split 35% head / 65% tail so errors/summaries survive.
    let budget_for_content = max_tokens.saturating_sub(18);
    let head_budget = (budget_for_content * 35) / 100;
    let tail_budget = budget_for_content.saturating_sub(head_budget);

    let head_text = bpe
        .decode(tokens[..head_budget].to_vec())
        .unwrap_or_default();
    let tail_start = raw_tokens.saturating_sub(tail_budget);
    let tail_text = bpe
        .decode(tokens[tail_start..].to_vec())
        .unwrap_or_default();

    let omitted_tokens = raw_tokens.saturating_sub(head_budget + tail_budget);
    let combined = format!(
        "{}\n... [ctxguard: {} tokens omitted to fit {} token budget] ...\n{}",
        head_text.trim_end(),
        omitted_tokens,
        max_tokens,
        tail_text.trim_start()
    );
    let kept_tokens = count_tokens(&combined, encoding);

    (combined, raw_tokens, kept_tokens, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_enforces_token_budget() {
        let sample = "error: compilation failed\n".repeat(120);
        let raw = count_tokens(&sample, TokenizerEncoding::O200kBase);
        assert!(raw > 200);

        let (capped, measured_raw, kept, truncated) =
            enforce_token_budget(&sample, 80, TokenizerEncoding::O200kBase);
        assert_eq!(measured_raw, raw);
        assert!(truncated);
        assert!(kept <= 85, "expected kept <= 85, got {kept}");
        assert!(capped.contains("tokens omitted"));
    }

    #[test]
    fn noop_when_under_budget() {
        let short = "fn main() {}";
        let (out, raw, kept, truncated) =
            enforce_token_budget(short, 500, TokenizerEncoding::Cl100kBase);
        assert_eq!(out, short);
        assert_eq!(raw, kept);
        assert!(!truncated);
    }
}
