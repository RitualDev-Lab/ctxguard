import { scanHighEntropySecrets } from "./dlp.js";

export interface RedactionReport {
  text: string;
  redactions_count: number;
  redacted_types: string[];
}

export interface SecretRule {
  kind: string;
  regex: RegExp;
  replacement: string;
}

export const SECRET_RULES: SecretRule[] = [
  {
    kind: "pem_private_key",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: "[REDACTED:PEM_PRIVATE_KEY]",
  },
  {
    kind: "aws_access_key",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: "[REDACTED:AWS_ACCESS_KEY]",
  },
  {
    kind: "github_token",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
    replacement: "[REDACTED:GITHUB_TOKEN]",
  },
  {
    kind: "pypi_token",
    regex: /\bpypi-[A-Za-z0-9_-]{32,}\b/g,
    replacement: "[REDACTED:PYPI_TOKEN]",
  },
  {
    kind: "anthropic_or_openai_key",
    regex: /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b/g,
    replacement: "[REDACTED:API_KEY]",
  },
  {
    kind: "slack_token",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    replacement: "[REDACTED:SLACK_TOKEN]",
  },
  {
    kind: "bearer_auth_header",
    regex: /(Authorization\s*:\s*Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi,
    replacement: "$1[REDACTED:BEARER_TOKEN]",
  },
  {
    kind: "db_uri_credentials",
    regex: /\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/([^:/\s]+):([^@\s]+)@/g,
    replacement: "$1://$2:[REDACTED:DB_PASSWORD]@",
  },
];

/**
 * Redacts API keys, tokens, DB credentials, and PEM private keys before prompt ingestion.
 */
export function redactSecrets(input: string): RedactionReport {
  let text = input;
  let total = 0;
  const types: string[] = [];

  for (const rule of SECRET_RULES) {
    const matches = text.match(rule.regex);
    if (matches && matches.length > 0) {
      total += matches.length;
      types.push(rule.kind);
      text = text.replace(rule.regex, rule.replacement);
    }
  }

  for (const hit of scanHighEntropySecrets(text)) {
    if (text.includes(hit.match)) {
      total += 1;
      if (!types.includes(hit.kind)) types.push(hit.kind);
      text = text.split(hit.match).join(`[REDACTED:${hit.kind.toUpperCase()}]`);
    }
  }

  return {
    text,
    redactions_count: total,
    redacted_types: types,
  };
}
