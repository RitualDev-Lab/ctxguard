use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionReport {
    pub text: String,
    pub redactions_count: usize,
    pub redacted_types: Vec<String>,
}

struct SecretRule {
    kind: &'static str,
    regex: Regex,
    replacement: &'static str,
}

fn secret_rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            SecretRule {
                kind: "pem_private_key",
                regex: Regex::new(
                    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                )
                .expect("pem regex"),
                replacement: "[REDACTED:PEM_PRIVATE_KEY]",
            },
            SecretRule {
                kind: "aws_access_key",
                regex: Regex::new(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b").expect("aws regex"),
                replacement: "[REDACTED:AWS_ACCESS_KEY]",
            },
            SecretRule {
                kind: "github_token",
                regex: Regex::new(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")
                    .expect("gh regex"),
                replacement: "[REDACTED:GITHUB_TOKEN]",
            },
            SecretRule {
                kind: "pypi_token",
                regex: Regex::new(r"\bpypi-[A-Za-z0-9_-]{32,}\b").expect("pypi regex"),
                replacement: "[REDACTED:PYPI_TOKEN]",
            },
            SecretRule {
                kind: "anthropic_or_openai_key",
                regex: Regex::new(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b").expect("llm key regex"),
                replacement: "[REDACTED:API_KEY]",
            },
            SecretRule {
                kind: "slack_token",
                regex: Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b").expect("slack regex"),
                replacement: "[REDACTED:SLACK_TOKEN]",
            },
            SecretRule {
                kind: "bearer_auth_header",
                regex: Regex::new(r"(?i)(Authorization\s*:\s*Bearer\s+)[A-Za-z0-9\-._~+/]+=*")
                    .expect("bearer regex"),
                replacement: "${1}[REDACTED:BEARER_TOKEN]",
            },
            SecretRule {
                kind: "db_uri_credentials",
                regex: Regex::new(r"\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://([^:/\s]+):([^@\s]+)@")
                    .expect("db uri regex"),
                replacement: "${1}://${2}:[REDACTED:DB_PASSWORD]@",
            },
        ]
    })
}

/// Redact secrets before any content enters LLM prompt caches or disk artifacts.
pub fn redact_secrets(input: &str) -> RedactionReport {
    let mut current = input.to_string();
    let mut total_count = 0usize;
    let mut kinds: Vec<String> = Vec::new();

    for rule in secret_rules() {
        let matches = rule.regex.find_iter(&current).count();
        if matches > 0 {
            total_count += matches;
            kinds.push(rule.kind.to_string());
            current = rule.regex.replace_all(&current, rule.replacement).into_owned();
        }
    }

    RedactionReport {
        text: current,
        redactions_count: total_count,
        redacted_types: kinds,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_api_keys_db_passwords_and_pem_blocks() {
        let sample = "GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef\nDATABASE_URL=postgres://admin:supersecret@db.internal:5432/prod\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQE\n-----END RSA PRIVATE KEY-----\n";
        let report = redact_secrets(sample);
        assert!(report.redactions_count >= 3);
        assert!(!report.text.contains("ghp_123456"));
        assert!(!report.text.contains("supersecret"));
        assert!(!report.text.contains("MIIEpAIBAAKCAQE"));
        assert!(report.text.contains("[REDACTED:GITHUB_TOKEN]"));
        assert!(report.text.contains("[REDACTED:DB_PASSWORD]"));
        assert!(report.text.contains("[REDACTED:PEM_PRIVATE_KEY]"));
    }
}
