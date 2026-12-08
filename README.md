# ctxguard ⚡

> **Enterprise Context Optimization, Security & Prompt-Cache Gateway (`v0.1.2`)**  
> Slash prompt `Cache read` token explosions by 70%+ with **Multi-Language Tree-sitter AST Skeletons**, **Log Deduplication & Noise Stripping**, **Pre-Ingestion Secret Redaction**, **TOML Sandbox Policies**, **HMAC-SHA256 Audit Logging**, and **Deterministic KV Prompt-Cache Prefix Alignment**.

[![CI](https://github.com/RitualDev-Lab/ctxguard/actions/workflows/ci.yml/badge.svg)](https://github.com/RitualDev-Lab/ctxguard/actions)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub_Marketplace-ctxguard-2563eb?style=flat-square&logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/ctxguard-ci-log-compactor-context-gate)
[![Release](https://img.shields.io/github/v/release/RitualDev-Lab/ctxguard?style=flat-square&color=38bdf8)](https://github.com/RitualDev-Lab/ctxguard/releases)
[![npm](https://img.shields.io/npm/v/@ritualdev-lab/ctxguard?style=flat-square&color=cb3837&logo=npm)](https://www.npmjs.com/package/@ritualdev-lab/ctxguard)
[![PyPI](https://img.shields.io/pypi/v/ritualdev-ctxguard?style=flat-square&color=3775A9&logo=pypi&logoColor=white)](https://pypi.org/project/ritualdev-ctxguard/)
[![GHCR](https://img.shields.io/badge/GHCR-ghcr.io%2Fritualdev--lab%2Fctxguard-06b6d4?style=flat-square&logo=docker&logoColor=white)](https://github.com/orgs/RitualDev-Lab/packages?repo_name=ctxguard)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![GitHub Sponsors](https://img.shields.io/badge/GitHub_Sponsors-RitualDev--Lab-ea4aaa?style=flat-square&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/RitualDev-Lab)

---

## Why `ctxguard`?

In multi-turn coding loops (Claude Code, Cursor, Windsurf, Antigravity), dumping a single 1,500-line file or verbose test log into turn 3 gets re-billed as **`Cache read`** on every subsequent turn (turns 4..50).

`ctxguard` intercepts and optimizes payloads **before prompt ingestion**—keeping system and tool prefixes deterministically aligned so KV prompt caching stays hot while cutting context bloat by 70%+.

---

## Multi-Engine Architecture (Phase 1 – Phase 3)

| Layer | Technology | Capabilities |
| :--- | :--- | :--- |
| **Native Core (`crates/ctxguard-core`)** | **Rust** | `tree-sitter` AST skeletons (TS, TSX, JS, Python, Rust, Go, Java, C, C++, C#, SQL, Ruby, PHP), `tiktoken-rs` hard token caps, ANSI/test-noise stripping + log dedup, JSON structural folding, SHA-256 session diff cache, secret redaction, TOML sandbox policy, HMAC-SHA256 audit chain. |
| **LLM Reverse Proxy (`go-proxy/`, `src/proxy/`)** | **Go + TypeScript** | Anthropic `/v1/messages` & OpenAI `/v1/chat/completions` proxy with deterministic tool sorting, `cache_control: { type: "ephemeral" }` breakpoint injection, oversized `tool_result` folding, `/metrics` (Prometheus), `/api/stats` (multi-user OTel), OTLP export, and `/dashboard` web UI. |
| **CLI, MCP Server & Hooks (`src/`)** | **TypeScript** | `wrap`, `read`, `compact`, `mcp`, `proxy`, `dashboard`, `skill`, `audit verify`, `policy check`, `init --policy`, `stats`, Claude Code `settings.json` hooks. |
| **Ecosystem (`vscode-extension/`, `sdks/python/`)** | **VS Code + Python** | Live status bar + Webview telemetry panel in VS Code (`vscode-ctxguard`), repo-stack `SKILL.md` generator, zero-dependency Python SDK (`pip install ritualdev-ctxguard`), and multi-arch binary release workflows. |

---

## Quickstart

### 1. Wrap Noisy Commands
```bash
npx @ritualdev-lab/ctxguard wrap --max-tokens 2000 -- npm test
```

### 2. Read AST Code Skeletons & Targeted Spans
```bash
# Initial read returns signatures, types, imports & line spans (with secrets redacted)
npx @ritualdev-lab/ctxguard read src/server.ts

# Re-reading an untouched file returns a 1-line SHA-256 stub; edits return compact hunks
npx @ritualdev-lab/ctxguard read src/server.ts

# Fetch a specific implementation span
npx @ritualdev-lab/ctxguard read src/server.ts --start 42 --end 95
```

### 3. Start the HTTP LLM Reverse Proxy & Live Dashboard
```bash
# TypeScript proxy + live web UI at http://127.0.0.1:4870/dashboard
npx @ritualdev-lab/ctxguard proxy --port 4870 --upstream https://api.anthropic.com

# High-throughput Go proxy with sticky session affinity + background fast tiering
cd go-proxy && go run ./cmd/ctxguard-proxy --listen :4871 --upstreams https://api.anthropic.com --fast-upstream http://127.0.0.1:11434
```

### 3b. Production Team Sidecar & GitHub Marketplace Action
```bash
# Team Go proxy + shared Semantic Index + Prometheus + pre-configured Grafana ROI dashboards
cd deploy && docker compose up -d

# Or deploy to Kubernetes via Helm chart:
helm install ctxguard ./deploy/helm/ctxguard
```
Use **[`RitualDev-Lab/ctxguard@v0.1.2`](https://github.com/marketplace/actions/ctxguard-ci-log-compactor-context-gate)** ([action.yml](action.yml)) in GitHub Actions workflows to compact failing CI logs into a single sticky PR comment, annotate policy/blob violations inline, and gate PRs:

```yaml
- uses: RitualDev-Lab/ctxguard@v0.1.2
  if: always()
  with:
    log-path: "test-output.log"
    changed-only: "true"
    comment-pr: "true"
    max-blob-kb: "512"
```

### 4. Zero-Config Multi-IDE Fleet Onboarding (`ctxguard init`)
```bash
# Auto-discovers, wires, and verifies installed AI coding clients in one pass:
# Claude Code, Cursor, Windsurf, Cline / Roo Code, OpenCode, GitHub Copilot, Codex CLI, Antigravity
npx @ritualdev-lab/ctxguard init --policy

# Wire all 8 clients regardless of prior config detection, or preview first with --dry-run
npx @ritualdev-lab/ctxguard init --all --dry-run

# Verify & ship cryptographic HMAC-SHA256 audit chain + tune policy rules
npx @ritualdev-lab/ctxguard audit verify
npx @ritualdev-lab/ctxguard policy optimize
```

### 4b. Multi-Registry Installation & Distribution
- **npm**: `npx @ritualdev-lab/ctxguard` (plus native platform packages `@ritualdev-lab/ctxguard-{linux-x64,win32-x64,darwin-arm64}`)
- **PyPI**: `pip install ritualdev-ctxguard` (`from ctxguard import ...`)
- **Container / GitHub Packages**: `docker pull ghcr.io/ritualdev-lab/ctxguard:latest`
- **Homebrew**: `brew install ritualdev-lab/tap/ctxguard`
- **VS Code Marketplace / Open VSX**: `vscode-ctxguard`
- **Official MCP Registry**: `io.github.RitualDev-Lab/ctxguard` ([server.json](server.json))

### 5. Benchmark Savings, Check Health & Inspect Live Telemetry
```bash
# Replay a recorded .jsonl session (or --sample) to prove cache-read & USD savings
npx @ritualdev-lab/ctxguard bench --sample

# Diagnose native Rust/Go binaries, hooks, policy & HMAC audit chain
npx @ritualdev-lab/ctxguard doctor

# View cumulative savings, upstream provider cache_read ratio & USD saved
npx @ritualdev-lab/ctxguard stats

# Build/query commit-keyed Semantic Repo Index, trace call paths & manage checkpoints
npx @ritualdev-lab/ctxguard index
npx @ritualdev-lab/ctxguard symbol verifyToken --impact
npx @ritualdev-lab/ctxguard path handleLogin querySession
npx @ritualdev-lab/ctxguard refactor rename oldFn newFn --dry-run
npx @ritualdev-lab/ctxguard checkpoint create --label pre-edit
# Run risky commands inside an isolated CoW overlay & inspect unified security fabric
npx @ritualdev-lab/ctxguard sandbox -- npm test
npx @ritualdev-lab/ctxguard policy check "DROP TABLE users" --type sql
npx @ritualdev-lab/ctxguard fabric status
# Inspect Context Debt hotspots, share signed savings badges & sync Cloud Control Plane
npx @ritualdev-lab/ctxguard debt
npx @ritualdev-lab/ctxguard bench --share
npx @ritualdev-lab/ctxguard bench --distill --write
npx @ritualdev-lab/ctxguard login --org ritualdev-lab --url https://cloud.ctxguard.io
npx @ritualdev-lab/ctxguard handoff --goal "Fix failing auth tests"
```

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

## Building & Testing from Source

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

## 💖 Sponsor & Support Open-Source Development

`ctxguard` is 100% open-source and MIT licensed. Your sponsorship directly funds cross-platform Rust/Go/TypeScript CI runners, benchmark infrastructure, and local-first AI security tooling.

<div align="center">

[![GitHub Sponsors](https://img.shields.io/badge/GitHub_Sponsors-RitualDev--Lab-ea4aaa?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/RitualDev-Lab)
[![Sponsor on Dodo Payments](https://img.shields.io/badge/Sponsor_via_Dodo-Payments-8b5cf6?style=for-the-badge&logo=shield&logoColor=white)](https://checkout.dodopayments.com/buy/pdt_0NpjONGugY5QkrFDUaPva)
[![Interactive Donation Portal](https://img.shields.io/badge/Donation_Portal-Cards%20%7C%20UPI%20%7C%20Apple%20Pay-ff5964?style=for-the-badge&logo=heart&logoColor=white)](https://ritualdev.in/donate)

<br/>

[**❤️ GitHub Sponsors**](https://github.com/sponsors/RitualDev-Lab) &nbsp;•&nbsp; [**⚡ Dodo Payments Checkout**](https://checkout.dodopayments.com/buy/pdt_0NpjONGugY5QkrFDUaPva) &nbsp;•&nbsp; [**🎁 Interactive Donation Portal (USD & INR UPI)**](https://ritualdev.in/donate)

<sub>🔒 *Instant digital sponsorship with global payment methods (GitHub Sponsors, Cards, UPI, Apple Pay) and zero paywalls.*</sub>

</div>

---

## License

MIT © [RitualDev Lab](https://ritualdev.in)
