# ctxguard ⚡

> **Open-source LLM Context Optimization, Security & Prompt-Cache Gateway (`v0.1.4`)**  
> **TL;DR:** `ctxguard` sits between AI coding agents (Claude Code, Cursor, Windsurf, Cline, Copilot, Codex CLI, Antigravity) and your codebase or LLM APIs to **compact verbose logs and file reads (`>70%` in sample benchmarks)**, preserve deterministic **KV prompt-cache hits**, redact recognized **`.env` secrets and API keys** pre-ingestion, and record actions in an append-only **HMAC-SHA256 audit chain**.

[![CI](https://github.com/RitualDev-Lab/ctxguard/actions/workflows/ci.yml/badge.svg)](https://github.com/RitualDev-Lab/ctxguard/actions/workflows/ci.yml)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub_Marketplace-ctxguard-2563eb?style=flat-square&logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/ctxguard-ci-log-compactor-context-gate)
[![Release](https://img.shields.io/github/v/release/RitualDev-Lab/ctxguard?style=flat-square&color=38bdf8)](https://github.com/RitualDev-Lab/ctxguard/releases)
[![npm](https://img.shields.io/npm/v/@ritualdev-lab/ctxguard?style=flat-square&color=cb3837&logo=npm)](https://www.npmjs.com/package/@ritualdev-lab/ctxguard)
[![PyPI](https://img.shields.io/pypi/v/ritualdev-ctxguard?style=flat-square&color=3775A9&logo=pypi&logoColor=white)](https://pypi.org/project/ritualdev-ctxguard/)
[![GHCR](https://img.shields.io/badge/GHCR-ghcr.io%2Fritualdev--lab%2Fctxguard-06b6d4?style=flat-square&logo=docker&logoColor=white)](https://github.com/orgs/RitualDev-Lab/packages?repo_name=ctxguard)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](LICENSE)
[![GitHub Sponsors](https://img.shields.io/badge/GitHub_Sponsors-RitualDev--Lab-ea4aaa?style=flat-square&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/RitualDev-Lab)

[Why ctxguard?](#why-ctxguard) · [Architecture](#multi-engine-architecture) · [Quickstart](#quickstart) · [Supported Stack](#supported-ides-languages--apis) · [Threat Boundaries & Parity](#threat-boundaries-platform-scope--registry-parity) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [`llms.txt`](llms.txt)

### Zero-Friction 30-Second Quickstart (No Clone Required)

```bash
npx -y @ritualdev-lab/ctxguard bench --sample
# Or with pnpm:
pnpm dlx @ritualdev-lab/ctxguard wrap --max-tokens 2000 -- npm test
```

<p align="center">
  <img src="assets/demo.gif" alt="ctxguard Live Terminal Demo" width="820" />
</p>

> 10-second terminal demo (see [`assets/demo.tape`](assets/demo.tape)): compares raw agent turns against AST-skeleton + KV-aligned compaction.

### Sample Benchmarks: Before vs After

Measured using the built-in sample harness (`npx -y @ritualdev-lab/ctxguard bench --sample`; actual savings vary by file structure, log noise, and agent prompt length):

| Sample Workload Metric | Without `ctxguard` | With `ctxguard` | Sample Benchmark Outcome |
| :--- | :---: | :---: | :---: |
| **Multi-turn session fixture (estimated turn cost)** | `48,200 tokens` (`$0.42 / turn` est.) | **`9,100 tokens` (`$0.08 / turn` est.)** | **`-81.1%` in sample fixture** |
| **Verbose CI / test output logs** | Full ANSI logs + repeated suites | **`tiktoken-rs` capped digest** | **`>70%` token reduction on sample logs** |
| **Repeat file inspections** | Full `1,500+ line` re-reads per turn | **1-line SHA-256 stub / hunk diff** | **Avoids redundant unchanged file re-reads** |
| **Secret & PII hygiene** | Raw `.env` & API keys exposed | **Local AES-GCM vault + HMAC-SHA256 ledger** | **Recognized secrets pseudonymized pre-egress** |


---

## Features & Why `ctxguard`?

In multi-turn AI coding sessions (Claude Code, Cursor, Windsurf, Cline, Codex CLI, Antigravity), dumping a single 1,500-line file, JSON dump, or verbose test log into turn 3 gets re-billed as **`Cache read`** on every subsequent turn (turns 4 through 50). Worse, unsorted MCP tool definitions and dynamic metadata break Anthropic and OpenAI prompt-cache prefixes, forcing costly cache misses.

**`ctxguard` intercepts payloads before prompt ingestion**—combining native Rust Tree-sitter AST skeletons, log deduplication, TOML sandbox policy checks, reversible secret redaction, and deterministic KV prompt-cache alignment in a 100% local-first runtime.

| Agent Pain Point | Without `ctxguard` | With `ctxguard` |
| :--- | :--- | :--- |
| **Repeated file reads** | Re-reads entire files verbatim on every turn (`1,500+ lines`) | Serves compact **Tree-sitter AST skeletons** + `# Lstart-Lend` spans, then 1-line **SHA-256 unchanged stubs** or line diffs |
| **Noisy test & build logs** | Streams raw ANSI progress bars, passing suites & stack repetition | Strips ANSI chatter and deduplicates passing noise under hard **`tiktoken-rs` token caps** (`>70%` smaller) |
| **Prompt-cache misses** | Non-deterministic tool ordering breaks Anthropic/OpenAI KV cache prefixes | Sorts tool schemas deterministically and injects sliding **`cache_control: { type: "ephemeral" }`** breakpoints |
| **Credential & PII leaks** | `.env` tokens, AWS/GitHub keys, and PEM blocks leak into third-party prompts | Pre-ingestion **reversible vault pseudonymization** + TOML sandbox rules + **HMAC-SHA256** audit ledger |
| **Verbose CI failures** | Raw multi-megabyte CI logs bury root-cause errors in PR runs | **[GitHub Marketplace Action](https://github.com/marketplace/actions/ctxguard-ci-log-compactor-context-gate)** posts one compacted sticky PR summary & enforces policy gates |

---

## Multi-Engine Architecture

| Layer | Technology | Capabilities |
| :--- | :--- | :--- |
| **Native Core (`crates/ctxguard-core`)** | **Rust** | `tree-sitter` AST skeletons (TS, TSX, JS, Python, Rust, Go, Java, C, C++, C#, SQL, Ruby, PHP), `tiktoken-rs` hard token caps, ANSI/test-noise stripping + log dedup, JSON structural folding, SHA-256 session diff cache, secret redaction, TOML sandbox policy, HMAC-SHA256 audit chain. |
| **LLM Reverse Proxy (`go-proxy/`, `src/proxy/`)** | **Go + TypeScript** | Anthropic `/v1/messages` & OpenAI `/v1/chat/completions` proxy with bearer-token & tenant isolation, LRU/TTL bounded session state, deterministic tool sorting, `cache_control: { type: "ephemeral" }` breakpoint injection, oversized `tool_result` folding, `/metrics` (Prometheus), `/api/stats` (OTel), OTLP export, and `/dashboard` web UI. |
| **CLI, MCP Server & Hooks (`src/`)** | **TypeScript** | `wrap`, `read`, `compact`, `mcp`, `proxy`, `dashboard`, `skill`, `audit verify`, `policy check`, `init --policy`, `stats`, Claude Code `settings.json` hooks, commit-keyed Semantic Repo Index, and Lazy MCP Schema Router (`ctx_find_tool` / `ctx_invoke_tool`). |
| **Ecosystem (`vscode-extension/`, `sdks/python/`)** | **VS Code + Python** | Live status bar + Webview telemetry panel in VS Code (`vscode-ctxguard`), repo-stack `SKILL.md` generator, zero-dependency Python SDK (`pip install ritualdev-ctxguard`), Grafana + Helm + Docker sidecars, and GitHub Marketplace Action. |

---

## Supported IDEs, Languages & APIs

- **8 Supported AI Coding Clients (`npx @ritualdev-lab/ctxguard init --policy`)** verified against [`src/integrations/fleet.ts`](src/integrations/fleet.ts):

| Client (`--clients`) | Tool | Config File Wired |
| :--- | :--- | :--- |
| `claude-code` | Claude Code | `.claude/settings.json` + `.mcp.json` |
| `cursor` | Cursor | `.cursor/mcp.json` |
| `windsurf` | Windsurf | `.windsurf/mcp_config.json` / `~/.codeium/windsurf/mcp_config.json` |
| `cline-roo` | Cline / Roo Code | `.roo/mcp.json` / VS Code Cline `cline_mcp_settings.json` |
| `opencode` | OpenCode | `opencode.json` / `~/.config/opencode/opencode.json` |
| `copilot` | GitHub Copilot (VS Code MCP) | `.vscode/mcp.json` |
| `codex` | Codex CLI | `.codex/config.toml` / `~/.codex/config.toml` |
| `antigravity` | Antigravity | `~/.gemini/antigravity/mcp_config.json` |

- **Native Rust Tree-sitter AST & Semantic Indexing**: TypeScript (`.ts`), TSX (`.tsx`), JavaScript (`.js`/`.jsx`), Python (`.py`), Rust (`.rs`), Go (`.go`), Java (`.java`), C (`.c`/`.h`), C++ (`.cpp`/`.cc`/`.cxx`/`.hpp`), C# (`.cs`), SQL (`.sql`), Ruby (`.rb`), and PHP (`.php`).
- **LLM API & Gateway Compatibility**: Anthropic `/v1/messages` (streaming SSE + `cache_read` attribution), OpenAI `/v1/chat/completions` (HTTP 429 failover), and local Ollama endpoints.

---

## Quickstart: Core 4-Command Workflow (Day 1)

```bash
# 1. See measured token & USD savings in 10 seconds
npx -y @ritualdev-lab/ctxguard bench --sample

# 2. Preview and wire your AI coding clients + starter ctxguard.toml policy
npx -y @ritualdev-lab/ctxguard init --dry-run
npx -y @ritualdev-lab/ctxguard init --policy

# 3. Wrap noisy test/build runners with ANSI stripping, dedup & hard token caps
npx -y @ritualdev-lab/ctxguard wrap --max-tokens 2000 -- npm test

# 4. Run ctxguard as your stdio MCP Context Proxy server
npx -y @ritualdev-lab/ctxguard mcp
```

### Real-Repo Before/After Benchmark Recipe (Jest / Vitest / Pytest)

Measure actual reduction on your own codebase before committing to config changes:

```bash
# JavaScript / TypeScript (Vitest / Jest)
npx vitest run > raw.log 2>&1
wc -c raw.log
npx -y @ritualdev-lab/ctxguard wrap --max-tokens 2000 --stats -- npx vitest run

# Python (Pytest)
pytest -vv > raw-py.log 2>&1
npx -y @ritualdev-lab/ctxguard compact --max-tokens 1500 < raw-py.log | wc -c

# Or replay a recorded Claude Code / MCP session log (.jsonl):
npx -y @ritualdev-lab/ctxguard bench ./session.jsonl
```

### Multi-Registry Installation & Distribution
- **npm**: `npx @ritualdev-lab/ctxguard` (prebuilt native packages for `@ritualdev-lab/ctxguard-{linux-x64,linux-arm64,win32-x64,darwin-arm64}`, with zero-dependency `ts-fallback` anywhere Node 20+ runs)
- **PyPI**: `pip install ritualdev-ctxguard` (`from ctxguard import CtxGuardClient, align_prompt_payload, redact_secrets`)
- **Container / GitHub Packages**: `docker pull ghcr.io/ritualdev-lab/ctxguard:latest`
- **Homebrew**: `brew install ritualdev-lab/tap/ctxguard`
- **VS Code Marketplace / Open VSX**: `vscode-ctxguard`
- **Official MCP Registry**: `io.github.RitualDev-Lab/ctxguard` ([server.json](server.json))

### Production Team Sidecar & GitHub Marketplace Action
```bash
# Team Go proxy + shared Semantic Index + Prometheus + pre-configured Grafana ROI dashboards
cd deploy && docker compose up -d

# Or deploy to Kubernetes via Helm chart:
helm install ctxguard ./deploy/helm/ctxguard
```
Use **[`RitualDev-Lab/ctxguard@v0.1.4`](https://github.com/marketplace/actions/ctxguard-ci-log-compactor-context-gate)** ([action.yml](action.yml)) in GitHub Actions workflows to compact failing CI logs into a single sticky PR comment, annotate policy/blob violations inline, and gate PRs:

```yaml
- uses: RitualDev-Lab/ctxguard@v0.1.4
  if: always()
  with:
    log-path: "test-output.log"
    changed-only: "true"
    comment-pr: "true"
    max-blob-kb: "512"
```

<details>
<summary><strong>Daily Utilities &amp; Enterprise Commands (read, proxy, semantic index, CoW sandbox, audit)</strong></summary>

```bash
# AST skeleton reads & SHA-256 unchanged stubs / hunks
npx @ritualdev-lab/ctxguard read src/server.ts
npx @ritualdev-lab/ctxguard read src/server.ts --start 42 --end 95

# TypeScript or Go SSE Reverse Proxy + /dashboard + /metrics
npx @ritualdev-lab/ctxguard proxy --port 4870 --upstream https://api.anthropic.com
cd go-proxy && go run ./cmd/ctxguard-proxy --listen :4871 --upstreams https://api.anthropic.com --fast-upstream http://127.0.0.1:11434

# Engine diagnostics (rust vs ts-fallback), telemetry & Context Debt
npx @ritualdev-lab/ctxguard doctor
npx @ritualdev-lab/ctxguard stats
npx @ritualdev-lab/ctxguard debt

# Semantic Repo Index, AST-scoped refactor & Plan-and-Verify checkpoints
npx @ritualdev-lab/ctxguard index
npx @ritualdev-lab/ctxguard symbol verifyToken --impact
npx @ritualdev-lab/ctxguard path handleLogin querySession
npx @ritualdev-lab/ctxguard refactor rename oldFn newFn --dry-run
npx @ritualdev-lab/ctxguard checkpoint create --label pre-edit

# CoW sandbox, SQL/TOML policy checks, HMAC audit chain & signed benchmark proof
npx @ritualdev-lab/ctxguard sandbox -- npm test
npx @ritualdev-lab/ctxguard policy check "DROP TABLE users" --type sql
npx @ritualdev-lab/ctxguard audit verify
npx @ritualdev-lab/ctxguard fabric status
npx @ritualdev-lab/ctxguard bench --share
npx @ritualdev-lab/ctxguard bench --distill --write
```

</details>

---

## MCP Tools Exposed (`ctxguard mcp`)

- `ctx_read_file` — Policy-checked AST skeleton on first read, SHA-256 unchanged stub or line diff on subsequent reads.
- `ctx_read_span` — Inclusive line slice for targeted inspection.
- `ctx_exec` / `ctx_sandbox_exec` — Sandboxed command execution (including Copy-on-Write ephemeral filesystem & network isolation via `cow: true`) with ANSI stripping, deduplication, and patchset extraction.
- `ctx_compact_log` — Compress arbitrary logs with pre-ingestion secret redaction.
- `ctx_fold_json` — Fold deep JSON payloads while keeping schemas and counts.
- `ctx_stats` — Multi-user savings telemetry, USD saved, redactions, and cache hits.
- `ctx_verify_audit` — Verify `.ctxguard/audit.jsonl` HMAC-SHA256 chain integrity.
- `ctx_symbol` / `ctx_callers` / `ctx_impact` / `ctx_dependency_path` — Commit-keyed Semantic Repo Index, call-graph queries, and shortest dependency paths (plus automatic speculative pre-fetch bundling on `ctx_read_file` and failing `ctx_exec`).
- `ctx_rename_symbol` / `ctx_regex_replace_ast` — Deterministic AST-scoped multi-file refactoring skipping comments and string literals.
- `ctx_checkpoint` — Plan-and-Verify git/workspace snapshots (`create`, `diff`, `rollback`, `list`) auto-summarized on failing test hooks.
- `ctx_create_handoff` — Emit HMAC-signed Sub-Agent Context Handoff Capsules.
- `ctx_find_tool` / `ctx_invoke_tool` — Lazy Schema Router multiplexing downstream MCP servers behind 2 meta-tools.

---

## Configuration & Building from Source

```bash
# TypeScript CLI, MCP Server, Proxy & Dashboard
npm install && npm run build && npm test

# Rust Native Core (Tree-sitter + tiktoken-rs + HMAC/TOML)
cargo test --workspace && cargo build --release

# Go HTTP LLM Reverse Proxy
cd go-proxy && go test -v ./... && go build ./...

# Python SDK
cd sdks/python && python -m unittest discover -s tests -v

# VS Code Extension
cd vscode-extension && npm install && npm run build
```

---

## Frequently Asked Questions (FAQ)

### What is `ctxguard` and how does it reduce AI coding agent token costs?
`ctxguard` is an open-source MCP server, CLI wrapper, and HTTP LLM reverse proxy built for AI coding agents. Instead of injecting raw source files, repetitive test logs, and unaligned JSON into every turn—where they get re-billed repeatedly as `Cache read` tokens—`ctxguard` serves Tree-sitter AST skeletons, SHA-256 diff stubs, and deduplicated logs under strict `tiktoken-rs` token budgets.

### How does `ctxguard` preserve Anthropic and OpenAI prompt caching?
Prompt caches invalidate whenever tool arrays, system prefixes, or early messages mutate. Both the TypeScript and Go reverse proxies in `ctxguard` sort tool definitions deterministically, fold oversized `tool_result` histories, and inject sliding `cache_control: { type: "ephemeral" }` breakpoints so upstream KV caches remain warm across long multi-turn agent loops.

### Which programming languages and IDEs work with `ctxguard`?
Native Rust Tree-sitter AST skeletoning and semantic indexing support 13 languages out of the box: **TypeScript, TSX, JavaScript, Python, Rust, Go, Java, C, C++, C#, SQL, Ruby, and PHP**. Running `ctxguard init --policy` auto-configures **Claude Code, Cursor, Windsurf, Cline / Roo Code, OpenCode, GitHub Copilot, Codex CLI, and Antigravity**.

### How does `ctxguard` prevent leaking `.env` secrets or API keys?
Every file read, log compaction, and JSON fold passes through TOML sandbox policy enforcement and pre-ingestion secret redaction before touching an LLM prompt. Sensitive tokens are replaced with reversible session surrogates in a local AES-GCM/scrypt-backed vault, and every access decision is recorded in a tamper-evident **HMAC-SHA256** audit chain.

### Can `ctxguard` run locally without external cloud calls?
Yes. The Rust native engine, TypeScript CLI/MCP server, Go reverse proxy, and Python SDK operate entirely locally with zero mandatory cloud telemetry, and support routing directly to local OpenAI-compatible or Ollama endpoints.

---

## 💖 Sponsor & Support Open-Source Development

`ctxguard` is open-source under the MIT License. Your sponsorship directly funds cross-platform Rust/Go/TypeScript CI runners, benchmark infrastructure, and local-first AI security tooling.

<div align="center">

[![GitHub Sponsors](https://img.shields.io/badge/GitHub_Sponsors-RitualDev--Lab-ea4aaa?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/RitualDev-Lab)
[![Sponsor on Dodo Payments](https://img.shields.io/badge/Sponsor_via_Dodo-Payments-8b5cf6?style=for-the-badge&logo=shield&logoColor=white)](https://checkout.dodopayments.com/buy/pdt_0NpjONGugY5QkrFDUaPva)
[![Interactive Donation Portal](https://img.shields.io/badge/Donation_Portal-Cards%20%7C%20UPI%20%7C%20Apple%20Pay-ff5964?style=for-the-badge&logo=heart&logoColor=white)](https://ritualdev.in/donate)

<br/>

[**❤️ GitHub Sponsors**](https://github.com/sponsors/RitualDev-Lab) &nbsp;•&nbsp; [**⚡ Dodo Payments Checkout**](https://checkout.dodopayments.com/buy/pdt_0NpjONGugY5QkrFDUaPva) &nbsp;•&nbsp; [**🎁 Interactive Donation Portal (USD & INR UPI)**](https://ritualdev.in/donate)

<sub>🔒 *Instant digital sponsorship with global payment methods (GitHub Sponsors, Cards, UPI, Apple Pay) and zero paywalls.*</sub>

</div>

---

## Threat Boundaries, Platform Scope & Registry Parity

- **What Is Inspected, Retained & Forwarded**: `ctxguard` inspects file reads, terminal/CI logs, and proxy payloads locally using Rust Tree-sitter/redaction engines, retaining AES-GCM surrogate mappings, SHA-256 diff hashes, and HMAC audit entries on host storage. **Outbound traffic** goes only to the upstream LLM/Ollama API configured in `ctxguard proxy` (or opt-in OTLP metrics), never to RitualDev servers. See [SECURITY.md](SECURITY.md) for out-of-scope threats (bypassed calls, host compromise, upstream provider retention).
- **Install Modes & Supported Versions**:
  - One-shot CLI / MCP (`Node.js >= 20.0.0`, MIT): `npx @ritualdev-lab/ctxguard mcp`
  - Global CLI (`ctxguard`): `npm install -g @ritualdev-lab/ctxguard`
  - Node.js / TS Library (`MIT`): `npm install @ritualdev-lab/ctxguard`
  - Python SDK (`MIT`, Python `>= 3.10`, `sdks/python/`): `pip install ritualdev-ctxguard`
- **Platform Prebuilt Native Packages**: Prebuilt `ctxguard-core` / `ctxguard-proxy` binaries target `linux-x64`, `win32-x64`, and `darwin-arm64`; other targets require building Rust/Go from source (`cargo build --release` + `go build`).

---

## Security, AI Specs & License

- **Security Policy & Threat Boundaries**: [SECURITY.md](SECURITY.md) — Report vulnerabilities via [GitHub Private Security Advisories](https://github.com/RitualDev-Lab/ctxguard/security/advisories/new)
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **AI / LLM Machine Specification**: [`llms.txt`](llms.txt) · [`SKILL.md`](SKILL.md)
- **Issue & PR Templates**: [.github/ISSUE_TEMPLATE](.github/ISSUE_TEMPLATE) · [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md)
- **License**: [MIT](LICENSE) © [RitualDev Lab](https://ritualdev.in)
