use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(Debug, Clone)]
struct CachedSnapshot {
    sha256: String,
    turn: usize,
    content: String,
    line_count: usize,
}

/// Result returned when checking or reading a file against the session diff cache.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cache_status", rename_all = "snake_case")]
pub enum DiffCacheOutcome {
    /// First time this file is observed in the session.
    Miss { sha256: String, turn: usize },
    /// Content hash matches the last read in this session.
    Unchanged { stub: String, sha256: String, last_turn: usize },
    /// Content changed; compact delta hunks returned instead of full file.
    Delta {
        diff: String,
        previous_sha256: String,
        new_sha256: String,
        turn: usize,
    },
}

/// Thread-safe per-session SHA-256 file cache preventing redundant re-injection of unchanged files.
#[derive(Debug, Default)]
pub struct SessionDiffCache {
    entries: Mutex<HashMap<(String, String), CachedSnapshot>>,
}

impl SessionDiffCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn hash_content(content: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        hex_encode(&hasher.finalize())
    }

    /// Record or compare a file read within `(session_id, path)`.
    pub fn check_and_update(&self, session_id: &str, path: &str, content: &str) -> DiffCacheOutcome {
        let sha256 = Self::hash_content(content);
        let line_count = content.lines().count();
        let key = (session_id.to_string(), path.to_string());

        let mut guard = self.entries.lock();
        if let Some(prev) = guard.get_mut(&key) {
            if prev.sha256 == sha256 {
                let short_hash = &sha256[..12.min(sha256.len())];
                let stub = format!(
                    "[ctxguard: `{path}` unchanged since turn {} (sha256: {short_hash}, {line_count} lines) — reuse version already in context]",
                    prev.turn
                );
                return DiffCacheOutcome::Unchanged {
                    stub,
                    sha256,
                    last_turn: prev.turn,
                };
            }

            let new_turn = prev.turn + 1;
            let diff = unified_line_delta(path, &prev.content, content);
            let prev_hash = prev.sha256.clone();
            prev.sha256 = sha256.clone();
            prev.turn = new_turn;
            prev.content = content.to_string();
            prev.line_count = line_count;

            return DiffCacheOutcome::Delta {
                diff,
                previous_sha256: prev_hash,
                new_sha256: sha256,
                turn: new_turn,
            };
        }

        guard.insert(
            key,
            CachedSnapshot {
                sha256: sha256.clone(),
                turn: 1,
                content: content.to_string(),
                line_count,
            },
        );
        DiffCacheOutcome::Miss { sha256, turn: 1 }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Produce a compact line-level delta with surrounding context rather than re-emitting an entire file.
fn unified_line_delta(path: &str, old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();

    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix + prefix < old_lines.len()
        && suffix + prefix < new_lines.len()
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_end = old_lines.len().saturating_sub(suffix);
    let new_end = new_lines.len().saturating_sub(suffix);
    let ctx_start = prefix.saturating_sub(2);
    let ctx_after_end = (new_end + 2).min(new_lines.len());

    let mut out = format!(
        "--- a/{path}\n+++ b/{path}\n@@ -{},{} +{},{} @@\n",
        ctx_start + 1,
        (old_end - prefix) + (prefix - ctx_start) + (ctx_after_end - new_end),
        ctx_start + 1,
        (new_end - prefix) + (prefix - ctx_start) + (ctx_after_end - new_end)
    );

    for line in &new_lines[ctx_start..prefix] {
        out.push_str(&format!(" {line}\n"));
    }
    for line in &old_lines[prefix..old_end] {
        out.push_str(&format!("-{line}\n"));
    }
    for line in &new_lines[prefix..new_end] {
        out.push_str(&format!("+{line}\n"));
    }
    for line in &new_lines[new_end..ctx_after_end] {
        out.push_str(&format!(" {line}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_unchanged_stub_and_delta_across_reads() {
        let cache = SessionDiffCache::new();
        let v1 = "line1\nline2\nline3\nline4\nline5\n";

        match cache.check_and_update("s1", "src/app.ts", v1) {
            DiffCacheOutcome::Miss { turn, .. } => assert_eq!(turn, 1),
            other => panic!("expected Miss, got {other:?}"),
        }

        match cache.check_and_update("s1", "src/app.ts", v1) {
            DiffCacheOutcome::Unchanged { stub, last_turn, .. } => {
                assert_eq!(last_turn, 1);
                assert!(stub.contains("unchanged since turn 1"));
            }
            other => panic!("expected Unchanged, got {other:?}"),
        }

        let v2 = "line1\nline2\nline3_modified\nline4\nline5\n";
        match cache.check_and_update("s1", "src/app.ts", v2) {
            DiffCacheOutcome::Delta { diff, turn, .. } => {
                assert_eq!(turn, 2);
                assert!(diff.contains("-line3"));
                assert!(diff.contains("+line3_modified"));
            }
            other => panic!("expected Delta, got {other:?}"),
        }
    }
}
