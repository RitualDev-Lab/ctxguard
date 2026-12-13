use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Tamper-evident hash-chained audit entry matching enterprise SOC2 / compliance requirements.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp: String,
    pub actor: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub action: String,
    pub target: String,
    pub decision: String,
    pub redactions_count: usize,
    pub raw_tokens: usize,
    pub kept_tokens: usize,
    pub prev_hash: String,
    pub entry_hmac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditVerifyResult {
    pub valid: bool,
    pub total_entries: usize,
    pub broken_seq: Option<u64>,
    pub reason: Option<String>,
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

#[allow(clippy::too_many_arguments)]
pub fn sign_entry(
    secret: &[u8],
    seq: u64,
    timestamp: &str,
    actor: &str,
    session_id: &str,
    action: &str,
    target: &str,
    decision: &str,
    redactions_count: usize,
    raw_tokens: usize,
    kept_tokens: usize,
    prev_hash: &str,
) -> AuditEntry {
    sign_entry_with_source(
        secret,
        seq,
        timestamp,
        actor,
        session_id,
        None,
        action,
        target,
        decision,
        redactions_count,
        raw_tokens,
        kept_tokens,
        prev_hash,
    )
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.is_empty() || ab.len() != bb.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[allow(clippy::too_many_arguments)]
pub fn sign_entry_with_source(
    secret: &[u8],
    seq: u64,
    timestamp: &str,
    actor: &str,
    session_id: &str,
    source: Option<&str>,
    action: &str,
    target: &str,
    decision: &str,
    redactions_count: usize,
    raw_tokens: usize,
    kept_tokens: usize,
    prev_hash: &str,
) -> AuditEntry {
    sign_entry_with_metadata(
        secret,
        seq,
        timestamp,
        actor,
        session_id,
        source,
        None,
        action,
        target,
        decision,
        redactions_count,
        raw_tokens,
        kept_tokens,
        prev_hash,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_entry_with_metadata(
    secret: &[u8],
    seq: u64,
    timestamp: &str,
    actor: &str,
    session_id: &str,
    source: Option<&str>,
    trace_id: Option<&str>,
    action: &str,
    target: &str,
    decision: &str,
    redactions_count: usize,
    raw_tokens: usize,
    kept_tokens: usize,
    prev_hash: &str,
) -> AuditEntry {
    let mut canonical = format!(
        "{seq}|{timestamp}|{actor}|{session_id}|{action}|{target}|{decision}|{redactions_count}|{raw_tokens}|{kept_tokens}|{prev_hash}"
    );
    if let Some(src) = source {
        canonical.push('|');
        canonical.push_str(src);
    }
    if let Some(tid) = trace_id {
        canonical.push('|');
        canonical.push_str(tid);
    }
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(canonical.as_bytes());
    let entry_hmac = hex_encode(&mac.finalize().into_bytes());

    AuditEntry {
        seq,
        timestamp: timestamp.to_string(),
        actor: actor.to_string(),
        session_id: session_id.to_string(),
        source: source.map(|s| s.to_string()),
        trace_id: trace_id.map(|t| t.to_string()),
        action: action.to_string(),
        target: target.to_string(),
        decision: decision.to_string(),
        redactions_count,
        raw_tokens,
        kept_tokens,
        prev_hash: prev_hash.to_string(),
        entry_hmac,
    }
}

pub fn verify_chain(secret: &[u8], entries: &[AuditEntry]) -> AuditVerifyResult {
    let mut expected_prev = "0".repeat(64);
    for (idx, entry) in entries.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if entry.seq != expected_seq {
            return AuditVerifyResult {
                valid: false,
                total_entries: entries.len(),
                broken_seq: Some(entry.seq),
                reason: Some(format!("sequence mismatch: expected {expected_seq}, got {}", entry.seq)),
            };
        }
        if entry.prev_hash != expected_prev {
            return AuditVerifyResult {
                valid: false,
                total_entries: entries.len(),
                broken_seq: Some(entry.seq),
                reason: Some("prev_hash chain broken".to_string()),
            };
        }
        let recomputed = sign_entry_with_metadata(
            secret,
            entry.seq,
            &entry.timestamp,
            &entry.actor,
            &entry.session_id,
            entry.source.as_deref(),
            entry.trace_id.as_deref(),
            &entry.action,
            &entry.target,
            &entry.decision,
            entry.redactions_count,
            entry.raw_tokens,
            entry.kept_tokens,
            &entry.prev_hash,
        );
        if !constant_time_eq_str(&recomputed.entry_hmac, &entry.entry_hmac) {
            return AuditVerifyResult {
                valid: false,
                total_entries: entries.len(),
                broken_seq: Some(entry.seq),
                reason: Some("HMAC signature mismatch (entry tampered)".to_string()),
            };
        }
        expected_prev = entry.entry_hmac.clone();
    }

    AuditVerifyResult {
        valid: true,
        total_entries: entries.len(),
        broken_seq: None,
        reason: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_detects_tampering_in_hmac_chain() {
        let secret = b"ctxguard-test-key";
        let genesis = "0".repeat(64);
        let e1 = sign_entry(secret, 1, "2026-12-07T00:00:00Z", "alice", "s1", "read", "src/a.ts", "allow", 0, 500, 120, &genesis);
        let e2 = sign_entry(secret, 2, "2026-12-07T00:00:05Z", "alice", "s1", "exec", "npm test", "allow", 1, 1000, 200, &e1.entry_hmac);

        let res = verify_chain(secret, &[e1.clone(), e2.clone()]);
        assert!(res.valid);
        assert_eq!(res.total_entries, 2);

        let mut tampered = e2;
        tampered.decision = "deny".to_string();
        let bad = verify_chain(secret, &[e1, tampered]);
        assert!(!bad.valid);
        assert_eq!(bad.broken_seq, Some(2));
    }
}
