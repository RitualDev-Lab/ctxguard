# ctxguard-core — Rust AST Context Compression & Guardrail Engine for AI Coding Agents

[![Crates.io](https://img.shields.io/crates/v/ctxguard-core.svg)](https://crates.io/crates/ctxguard-core)
[![Docs.rs](https://img.shields.io/docsrs/ctxguard-core)](https://docs.rs/ctxguard-core)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

**`ctxguard-core`** is the native Rust core library and NDJSON stdio worker powering **[CtxGuard](https://github.com/RitualDev-Lab/ctxguard)** ([ritualdev.in/ctxguard](https://ritualdev.in/ctxguard/)). It compresses source files, build logs, compiler diagnostics, git diffs, and JSON payloads by **60–85% in tokens** before they hit LLM context windows—while redacting leaked credentials, neutralizing prompt-injection attempts, enforcing workspace policies, and verifying tamper-evident HMAC audit chains.

---

## Key Capabilities

- **12-Language Tree-sitter AST Skeletons (`ast`):** Extracts signatures, types, structs, classes, exports, and doc-comments while eliding verbose function bodies across **TypeScript, JavaScript, Python, Rust, Go, Java, C, C++, C#, SQL, Ruby, and PHP**.
- **SHA-256 Session Diff Caching (`diff_cache`):** Tracks file hashes per `session_id` so unchanged re-reads collapse into a compact stub and modified files return only semantic line deltas (`diff_unchanged` / `diff_delta`).
- **Build Log & Compiler Diagnostics Compaction (`log_compact`, `diagnostics`):** Deduplicates repetitive test/CI output, groups compiler errors, and slices noisy git diffs cleanly.
- **Structural JSON Folding (`json_fold`):** Summarizes large API responses and lockfile/config trees while preserving schema shape and key samples.
- **Exact `tiktoken-rs` Budgeting (`tokenizer`):** Enforces hard token caps (`o200k_base`) plus `adaptive_token_budget(turn, explicit_cap)` that tightens per-turn context limits (`4000 → 2000 → 1200 → 800`) as agent conversations deepen.
- **Pre-Ingestion Secret & Prompt-Injection Defense (`redact`, `dlp`):** Redacts API keys, tokens, and private keys **before** AST parsing or diff caching, and sanitizes prompt-injection markers inside untrusted logs/diffs.
- **Policy Evaluation & Tamper-Evident Audit Verification (`policy`, `audit`):** Evaluates path, shell command, and SQL rules from TOML policy bundles and verifies HMAC-chained audit ledgers.

---

## Installation

### Use as a Rust Library

```bash
cargo add ctxguard-core
```

Or in `Cargo.toml`:

```toml
[dependencies]
ctxguard-core = "0.1.9"
```

### Install the Standalone Native Worker Binary

```bash
cargo install ctxguard-core
ctxguard-core --version
```

---

## Rust Library Quickstart

```rust
use ctxguard_core::{adaptive_token_budget, ContextEngine};

fn main() {
    let engine = ContextEngine::new();

    // 1. Compress source files into Tree-sitter AST skeletons (with secret redaction & diff caching)
    let source = r#"
        pub fn compute_invoice(amount_cents: u64) -> u64 {
            let tax = amount_cents / 10;
            amount_cents + tax
        }
    "#;
    let first_read = engine.optimize_file_read(
        "session-1",
        "src/billing.rs",
        source,
        None,
        None,
        Some(1200),
        false,
    );
    println!(
        "mode={} saved={} tokens ({:.1}%)",
        first_read.mode, first_read.saved_tokens, first_read.reduction_pct
    );

    // Re-reading the unchanged file in the same session returns a compact diff cache stub
    let second_read = engine.optimize_file_read(
        "session-1",
        "src/billing.rs",
        source,
        None,
        None,
        None,
        false,
    );
    assert!(second_read.cache_hit);

    // 2. Compact compiler diagnostics, git diffs, and repetitive CI logs
    let log_res = engine.optimize_log("INFO ok\nINFO ok\nerror[E0308]: mismatched types", Some(800));
    println!("Compacted log ({} kept tokens):\n{}", log_res.kept_tokens, log_res.output);

    // 3. Fold large JSON payloads structurally
    let json_res = engine.optimize_json(r#"{"items":[1,2,3,4,5],"meta":{"ok":true}}"#, Some(400));
    println!("Folded JSON: {}", json_res.output);

    // 4. Adaptive per-turn budget tightening
    assert_eq!(adaptive_token_budget(1, None), 4000);
    assert_eq!(adaptive_token_budget(20, None), 1200);
}
```

---

## NDJSON Stdio Worker Protocol (`ctxguard-core` binary)

When launched without `--version`, `ctxguard-core` runs a high-speed newline-delimited JSON-RPC worker over `stdin` / `stdout`, supporting:

| Operation (`op`) | Purpose |
|---|---|
| `health` | Returns engine readiness and crate version |
| `read_file` | Redact secrets, check session diff cache, extract Tree-sitter skeleton / JSON fold, enforce token cap |
| `compact_log` | Redact secrets, sanitize prompt injections, group diagnostics/diffs, compact logs |
| `fold_json` | Structurally fold oversized JSON outputs within token budget |
| `check_policy` | Evaluate `path`, `command`, or `sql` against TOML policy rules |
| `verify_audit` | Cryptographically verify sequential HMAC audit ledger integrity |

Example request:

```json
{"op":"health","id":1}
```

---

## Supported AST Languages

| Language | Extensions / Hints |
|---|---|
| TypeScript / TSX | `.ts`, `.tsx` |
| JavaScript / JSX | `.js`, `.jsx`, `.mjs`, `.cjs` |
| Python | `.py` |
| Rust | `.rs` |
| Go | `.go` |
| Java | `.java` |
| C / C++ | `.c`, `.h`, `.cpp`, `.cc`, `.hpp` |
| C# | `.cs` |
| SQL | `.sql` |
| Ruby | `.rb` |
| PHP | `.php` |

---

## CtxGuard Multi-Language Ecosystem

- **TypeScript CLI & MCP Server (`npm`):** `npx -y @ritualdev-lab/ctxguard`
- **Python SDK (`PyPI`):** `pip install ritualdev-ctxguard`
- **Go Telemetry/Proxy Module (`pkg.go.dev`):** `github.com/RitualDev-Lab/ctxguard/go-proxy`
- **Documentation & Enterprise Control Plane:** [ritualdev.in/ctxguard](https://ritualdev.in/ctxguard/) · [github.com/RitualDev-Lab/ctxguard](https://github.com/RitualDev-Lab/ctxguard)

---

## License

MIT © [RitualDev Lab](https://github.com/RitualDev-Lab/ctxguard)
