# Security Policy

## Supported Versions

Security updates are delivered on the latest `main` release line:

| Version | Supported |
| :--- | :--- |
| `0.1.x` (`v0.1.2+`) | ✅ Supported |
| `< 0.1.0` | ❌ Unsupported |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities, secret redaction bypasses, or proxy auth issues in public GitHub issues with real credentials.

1. **Preferred**: Open a [GitHub Private Security Advisory](https://github.com/RitualDev-Lab/ctxguard/security/advisories/new).
2. **Email**: Contact `security@ritualdev.in` with reproduction steps (using **synthetic dummy tokens only**), affected component (`ctxguard-core`, CLI/MCP, Go/TS proxy, Python SDK, or GitHub Action), and suggested remediation if available.

We aim to acknowledge reports within **48 hours** and release coordinated fixes promptly.

---

## Threat Model & Boundaries

- **What Inputs Are Inspected**:
  - Source files, terminal/CI command outputs, JSON tool results, and git diffs routed through `ctxguard read`, `ctxguard wrap`, `ctxguard compact`, MCP tools, or the Go/TypeScript HTTP proxy (`/v1/messages`, `/v1/chat/completions`).
  - Pre-ingestion payload checks against TOML sandbox policies, secret patterns/entropy rules, and deterministic KV prompt-cache prefix normalization.
- **What Stays Local vs. Leaves the Machine**:
  - **Strictly Local**: Rust `ctxguard-core` AST skeletoning, log deduplication, TOML sandbox evaluation, AES-GCM/scrypt surrogate vault pseudonymization, and local HMAC-SHA256 audit log appending.
  - **Outbound Network Calls**: When running `ctxguard proxy`, normalized/redacted prompts are forwarded to the **upstream LLM endpoint you configure** (e.g., Anthropic, OpenAI, or local Ollama). Optional OTLP/metrics telemetry exports occur only if explicitly configured. Core CLI/MCP operations do not send telemetry to RitualDev servers.
- **What Is Retained**:
  - Local encrypted surrogate vault entries (for session rehydration), SHA-256 file diff cache hashes, and append-only HMAC-SHA256 audit chain logs on disk/memory.
- **Out-of-Scope Threats**:
  - Prompts or files transmitted directly to AI tools or HTTP APIs bypassing `ctxguard` wrappers/proxies.
  - Compromised host kernels or root processes reading local vault memory/files.
  - Upstream LLM provider data-retention/logging practices once a redacted prompt leaves the proxy.
  - Arbitrary compiled binaries performing out-of-band network exfiltration outside TOML command/path policy gates.
