use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;

/// Configuration for stripping terminal noise and deduplicating log lines.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogCompactionOptions {
    pub strip_ansi: bool,
    pub strip_passing_noise: bool,
    pub deduplicate: bool,
    pub max_unique_lines: usize,
}

impl Default for LogCompactionOptions {
    fn default() -> Self {
        Self {
            strip_ansi: true,
            strip_passing_noise: true,
            deduplicate: true,
            max_unique_lines: 400,
        }
    }
}

fn ansi_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]").expect("valid ansi regex"))
}

fn timestamp_uuid_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b\d+\.\d+ms\b|\b\d+ms\b)",
        )
        .expect("valid norm regex")
    })
}

fn is_high_signal_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("error")
        || lower.contains("fail")
        || lower.contains("panic")
        || lower.contains("exception")
        || lower.contains("traceback")
        || lower.contains("warn")
        || lower.contains("fatal")
        || lower.contains("exit code")
        || lower.contains("not ok")
        || lower.contains("✖")
        || lower.contains("×")
}

fn is_disposable_noise(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return true;
    }
    if is_high_signal_line(trimmed) {
        return false;
    }
    trimmed.starts_with("ok ")
        || trimmed.starts_with("✔ ")
        || trimmed.starts_with("✓ ")
        || trimmed.starts_with("npm notice ")
        || trimmed.starts_with("Downloading ")
        || trimmed.starts_with("Progress: resolved ")
        || trimmed.starts_with("Compiling ")
        || (trimmed.starts_with("test ") && trimmed.ends_with("... ok"))
}

/// Resolve carriage returns (`\r`) so progress bars collapse to their final state,
/// then strip ANSI codes, passing test chatter, and deduplicate repeated log templates.
pub fn compact_log(raw: &str, options: &LogCompactionOptions) -> String {
    let mut cleaned_lines: Vec<String> = Vec::new();
    let mut noise_dropped = 0usize;

    for raw_line in raw.lines() {
        // Keep only the final overwrite segment if `\r` spinner updates occurred.
        let after_cr = raw_line.rsplit('\r').next().unwrap_or(raw_line);
        let line = if options.strip_ansi {
            ansi_regex().replace_all(after_cr, "").into_owned()
        } else {
            after_cr.to_string()
        };

        let trimmed = line.trim_end();
        if options.strip_passing_noise && is_disposable_noise(trimmed) {
            noise_dropped += 1;
            continue;
        }
        cleaned_lines.push(trimmed.to_string());
    }

    if !options.deduplicate {
        let mut out = cleaned_lines.join("\n");
        if noise_dropped > 0 {
            out.push_str(&format!("\n[ctxguard: stripped {noise_dropped} noise/passing lines]"));
        }
        return out;
    }

    // Group repeated lines while preserving first-seen chronological order.
    let norm_re = timestamp_uuid_regex();
    let mut order: Vec<String> = Vec::new();
    let mut counts: HashMap<String, (usize, String)> = HashMap::new();

    for line in cleaned_lines {
        let key = if is_high_signal_line(&line) {
            // Preserve distinct error messages while collapsing identical timestamps/UUIDs.
            norm_re.replace_all(&line, "<N>").into_owned()
        } else {
            norm_re.replace_all(&line, "<N>").into_owned()
        };

        match counts.get_mut(&key) {
            Some((cnt, _)) => *cnt += 1,
            None => {
                order.push(key.clone());
                counts.insert(key, (1, line));
            }
        }
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut dedup_saved = 0usize;
    let total_unique = order.len();

    for (idx, key) in order.into_iter().enumerate() {
        if let Some((cnt, sample)) = counts.get(&key) {
            if idx < options.max_unique_lines || is_high_signal_line(sample) {
                if *cnt > 1 {
                    dedup_saved += cnt - 1;
                    out_lines.push(format!("{sample} [x{cnt} repeated]"));
                } else {
                    out_lines.push(sample.clone());
                }
            }
        }
    }

    if total_unique > options.max_unique_lines {
        out_lines.push(format!(
            "[ctxguard: omitted {} low-signal lines exceeding cap; retained all errors/warnings]",
            total_unique - options.max_unique_lines
        ));
    }
    if noise_dropped > 0 || dedup_saved > 0 {
        out_lines.push(format!(
            "[ctxguard: stripped {noise_dropped} noise lines, collapsed {dedup_saved} duplicate lines]"
        ));
    }

    out_lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_passing_tests_and_deduplicates() {
        let mut log = String::new();
        for i in 1..=80 {
            log.push_str(&format!("\x1b[32m✔ test case #{i} passed (1.2ms)\x1b[0m\n"));
        }
        for i in 1..=25 {
            log.push_str(&format!(
                "2026-12-07T10:00:{i:02}Z INFO worker polling queue id=00000000-0000-0000-0000-000000000000\n"
            ));
        }
        log.push_str("\x1b[31mERROR: Assertion failed at src/auth.ts:42\x1b[0m\n");

        let compacted = compact_log(&log, &LogCompactionOptions::default());
        assert!(compacted.contains("ERROR: Assertion failed at src/auth.ts:42"));
        assert!(compacted.contains("[x25 repeated]"));
        assert!(!compacted.contains("\x1b[31m"));
        assert!(compacted.len() < log.len() / 5);
    }
}
