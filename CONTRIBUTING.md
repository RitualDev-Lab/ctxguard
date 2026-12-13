# Contributing to ctxguard

Thank you for your interest in contributing to **ctxguard**! We welcome pull requests across the Rust core engine, Go reverse proxy, TypeScript CLI/MCP server, Python SDK, VS Code extension, and documentation.

---

## Development Setup

`ctxguard` is a multi-language workspace using Node.js 20+, TypeScript (ESM), Rust (stable), Go 1.22+, and Python 3.10+.

```bash
# 1. Clone your fork
git clone https://github.com/<your-username>/ctxguard.git
cd ctxguard

# 2. Install TypeScript dependencies & verify
npm ci
npm run lint
npm run build
npm test
npm run verify:versions

# 3. Rust core checks (when editing crates/ctxguard-core)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 4. Go reverse proxy checks (when editing go-proxy/)
cd go-proxy && go test -v ./... && go build ./...

# 5. Python SDK checks (when editing sdks/python/)
cd sdks/python && python -B -m unittest discover -s tests -v
```

---

## Guidelines

### 1. Code Standards & Tooling
- TypeScript and JSON formatting/linting is enforced with [Biome](https://biomejs.dev/):
  ```bash
  npm run lint
  npm run format
  ```
- Rust code must pass `cargo clippy --workspace --all-targets -- -D warnings` with zero warnings.
- Whenever bumping the release version, update all manifests (`package.json`, `package-lock.json`, `Cargo.toml`, `server.json`, `packages/*/package.json`, `sdks/python/pyproject.toml`, `sdks/python/ctxguard/__init__.py`, `README.md`, `CHANGELOG.md`) and verify with `npm run verify:versions`.

### 2. Never Hardcode Real or Synthetic Secrets in Tests
> [!IMPORTANT]
> GitHub Secret Scanning Push Protection blocks commits containing realistic token prefixes (such as literal `sk-proj-...` or `AKIA...`).
> Always construct test fixtures dynamically in code (e.g., `["sk-proj-", "example"].join("")`).

### 3. Pull Request Process
1. Create a feature branch from `main` (e.g., `feat/my-improvement` or `fix/issue-123`).
2. Add or update unit tests covering your changes and ensure `npm run lint`, `npm run build`, and `npm test` pass locally.
3. Open a pull request against `RitualDev-Lab/ctxguard:main` using `.github/PULL_REQUEST_TEMPLATE.md`.

---

## Security & Governance

- Please report security vulnerabilities privately via `security@ritualdev.in` or a [GitHub Private Security Advisory](https://github.com/RitualDev-Lab/ctxguard/security/advisories/new) (see [SECURITY.md](SECURITY.md)).
- `ctxguard` is maintained by [RitualDev Lab](https://github.com/RitualDev-Lab) ([CODEOWNERS](CODEOWNERS)):
  - **Divyanshu Jethi** ([@divyanshujethi](https://github.com/divyanshujethi)) — Founder & Lead
  - **Sakshi Sharma** ([@Sakshisharma1616](https://github.com/Sakshisharma1616)) — Core Maintainer & Product
  - **RitualDev** ([@Ritual-Dev-Git](https://github.com/Ritual-Dev-Git)) — Core Maintainer & Infra
