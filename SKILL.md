---
name: ctxguard
description: Token-efficient file reading and shell execution using ContextGuard AST skeletons, log deduplication, and SHA-256 session diff caching.
---

# ContextGuard Agent Skill

Use `ctxguard` to minimize cache-read token accumulation in multi-turn coding sessions:

1. **AST Skeletons First**: Inspect source files through `ctx_read_file` (or `ctxguard read <file>`) so imports, types, and function signatures stay visible with `# L<start>-L<end>` spans while large function bodies stay folded.
2. **Targeted Spans**: Fetch full lines only for the exact implementation span you need via `ctx_read_span(path, start_line, end_line)`.
3. **Shell & Log Proxy**: Wrap verbose test/build/diff commands with `ctx_exec` or `ctxguard wrap -- <cmd>` to strip ANSI sequences, progress spinners, and passing-test chatter while retaining errors, warnings, and exit codes.
4. **Session Diff Caching**: When `ctxguard` returns an unchanged SHA-256 stub or line delta, reuse the snapshot already present in context instead of re-reading the file verbatim.
