# ctxguard ⚡

> **Smart MCP Context & Shell Proxy for Coding Agents (`v0.1.0`)**  
> Slash prompt `Cache read` token explosions by 70%+ with **Multi-Language Tree-sitter AST Skeletons**, **Log Deduplication & Noise Stripping**, **Structural JSON Folding**, **tiktoken-rs Hard Token Budgeting**, and **SHA-256 Session Diff Caching**.

[![CI](https://github.com/RitualDev-Lab/ctxguard/actions/workflows/ci.yml/badge.svg)](https://github.com/RitualDev-Lab/ctxguard/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

---

## Why `ctxguard`?

In multi-turn coding loops (Claude Code, Cursor, Windsurf, Antigravity), dumping a single 1,500-line file or verbose test log into turn 3 gets re-billed as **`Cache read`** on every subsequent turn (turns 4..50).

`ctxguard` compresses oversized payloads **at ingestion time**—keeping earlier conversation prefixes byte-for-byte immutable so prompt caching hits remain intact while drastically shrinking context size.

---

## Phase 1 Architecture

| Component | Technology | Capability |
| :--- | :--- | :--- |
| **Native Core (`crates/ctxguard-core`)** | **Rust** | `tree-sitter` AST skeletons (TS, TSX, JS, Python, Rust, Go), `tiktoken-rs` (`o200k_base` / `cl100k_base`) exact token budgeting, ANSI/spinner/test-noise stripping + log deduplication, JSON structural folding, and thread-safe SHA-256 session diff cache over stdio JSON-RPC. |
| **CLI, MCP Proxy & Hooks (`src/`)** | **TypeScript** | `ctxguard wrap`, `ctxguard read`, `ctxguard compact`, MCP stdio server (`ctx_read_file`, `ctx_read_span`, `ctx_exec`, `ctx_compact_log`, `ctx_fold_json`, `ctx_stats`), Claude Code `settings.json` hook handler, and seamless TypeScript fallback when `ctxguard-core` is not compiled locally. |

---

## Quickstart

### 1. Wrap Noisy Commands
```bash
npx @ritualdev-lab/ctxguard wrap --max-tokens 2000 -- npm test
```

### 2. Read AST Code Skeletons & Targeted Spans
```bash
# Initial read returns signatures, types, imports & line spans
npx @ritualdev-lab/ctxguard read src/server.ts

# Re-reading an untouched file returns a 1-line SHA-256 stub; edits return compact hunks
npx @ritualdev-lab/ctxguard read src/server.ts

# Fetch a specific implementation span
npx @ritualdev-lab/ctxguard read src/server.ts --start 42 --end 95
```

### 3. Install Claude Code Hooks & MCP Proxy
```bash
# Writes .claude/settings.json hooks, .mcp.json entry, and SKILL.md non-destructively
npx @ritualdev-lab/ctxguard init
```

### 4. Inspect Cumulative Token Savings
```bash
npx @ritualdev-lab/ctxguard stats
```

---

## MCP Tools Exposed (`ctxguard mcp`)

- `ctx_read_file` — AST skeleton on first read, SHA-256 unchanged stub or line diff on subsequent reads.
- `ctx_read_span` — Inclusive line slice for targeted inspection.
- `ctx_exec` — Execute workspace commands with ANSI/test-noise stripping, deduplication, and token budgeting.
- `ctx_compact_log` — Compress arbitrary logs.
- `ctx_fold_json` — Fold deep JSON payloads while keeping top-level schemas and counts.
- `ctx_stats` — Session & cumulative savings telemetry.

---

## Building from Source

```bash
# TypeScript CLI & MCP Server
npm install
npm run build
npm test

# Native Rust Core (Tree-sitter + tiktoken-rs)
cargo build --release
cargo test
```

## License

MIT © [RitualDev Lab](https://ritualdev.in)
