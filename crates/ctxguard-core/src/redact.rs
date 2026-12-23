use crate::dlp::shannon_entropy;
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
            SecretRule {
                kind: "jwt_token",
                regex: Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
                    .expect("jwt regex"),
                replacement: "[REDACTED:JWT_TOKEN]",
            },
        ]
    })
}

fn assigned_secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:^|[^A-Za-z0-9_-])([A-Za-z0-9_-]{3,128})(?:\\?['"])?\s*[:=]\s*(?:\\?['"])?([A-Za-z0-9+/_=-]{20,})"#,
        )
        .expect("assigned secret regex")
    })
}

fn is_secret_key_name(key: &str) -> bool {
    static KEY_RE: OnceLock<Regex> = OnceLock::new();
    let re = KEY_RE.get_or_init(|| {
        Regex::new(
            r"(?:^|[_-])(?:secret|token|api[_-]?key|auth[_-]?key|access[_-]?key|password|passwd|credentials?)(?:$|[_-])",
        )
        .expect("secret key segment regex")
    });
    let mut normalized = String::with_capacity(key.len() + 4);
    let mut prev_lower_or_digit = false;
    for ch in key.chars() {
        if ch.is_ascii_uppercase() && prev_lower_or_digit {
            normalized.push('_');
        }
        normalized.push(ch.to_ascii_lowercase());
        prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }
    re.is_match(&normalized)
}

/// Redact secrets (regex + JWT + high-entropy credentials) before any content enters LLM prompt caches or disk artifacts.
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

    let mut entropy_replacements: Vec<String> = Vec::new();
    for cap in assigned_secret_regex().captures_iter(&current) {
        let key_ok = cap
            .get(1)
            .is_some_and(|m| is_secret_key_name(m.as_str()));
        if !key_ok {
            continue;
        }
        if let Some(val_match) = cap.get(2) {
            let val = val_match.as_str();
            if !val.starts_with("[REDACTED:")
                && !val.starts_with("<<CTX_SECRET_")
                && shannon_entropy(val) >= 3.5
            {
                let has_upper = val.chars().any(|c| c.is_ascii_uppercase());
                let has_lower = val.chars().any(|c| c.is_ascii_lowercase());
                let has_digit = val.chars().any(|c| c.is_ascii_digit());
                if (has_upper && has_lower) || ((has_upper || has_lower) && has_digit) {
                    entropy_replacements.push(val.to_string());
                }
            }
        }
    }
    for secret_val in entropy_replacements {
        if current.contains(&secret_val) {
            current = current.replace(&secret_val, "[REDACTED:HIGH_ENTROPY_SECRET]");
            total_count += 1;
            if !kinds.iter().any(|k| k == "high_entropy_secret") {
                kinds.push("high_entropy_secret".to_string());
            }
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

    #[test]
    fn redacts_env_prefixed_json_and_bare_assigned_secrets_without_false_positives() {
        let sample = concat!(
            "MY_SERVICE_API_KEY=Xk9pL2mQ7vR4tW8zB1nC6yD3\n",
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
            "DATABASE_PASSWORD=\"P4ssw0rdValueWithHighEntropy99\"\n",
            "{\"api_key\":\"Ab3Cd5Ef7Gh9Ij1Kl3Mn5Op7Qr\",\"password\":\"Zy9Xw7Vu5Ts3Rq1Po9Nm7Lk5Ji\"}\n",
            "api_key: Qw8Er6Ty4Ui2Op0As9Df7Gh5Jk\n",
            "GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef\n",
            "tokenizer_model=claude-3-5-sonnet-20241022\n",
            "public_key=Mn9Pq7Rs5Tu3Vw1Xy8Za6Bc4De\n",
            "MY_API_KEY=your_lowercase_placeholder_key_value\n"
        );
        let report = redact_secrets(sample);
        assert!(report.redactions_count >= 7);
        assert!(!report.text.contains("Xk9pL2mQ7vR4tW8zB1nC6yD3"));
        assert!(!report.text.contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"));
        assert!(!report.text.contains("P4ssw0rdValueWithHighEntropy99"));
        assert!(!report.text.contains("Ab3Cd5Ef7Gh9Ij1Kl3Mn5Op7Qr"));
        assert!(!report.text.contains("Zy9Xw7Vu5Ts3Rq1Po9Nm7Lk5Ji"));
        assert!(!report.text.contains("Qw8Er6Ty4Ui2Op0As9Df7Gh5Jk"));
        assert!(!report.text.contains("ghp_123456"));
        assert!(report.text.contains("tokenizer_model=claude-3-5-sonnet-20241022"));
        assert!(report.text.contains("public_key=Mn9Pq7Rs5Tu3Vw1Xy8Za6Bc4De"));
        assert!(report.text.contains("MY_API_KEY=your_lowercase_placeholder_key_value"));
        assert!(report.redacted_types.contains(&"high_entropy_secret".to_string()));

        // Idempotent on redacted output
        let second = redact_secrets(&report.text);
        assert_eq!(second.redactions_count, 0);
        assert_eq!(second.text, report.text);
    }
}
