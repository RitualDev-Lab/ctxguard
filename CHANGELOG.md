# Changelog

All notable changes to `@ritualdev-lab/ctxguard` and `ritualdev-ctxguard` are documented here.

## [0.1.8] - 2026-12-23
- **DLP Secret Redaction Parity & Security Hardening (`#82`)**: Fixed `\b`-anchored assigned-secret regex and JSON quote boundary bypasses across TypeScript (`src/security/dlp.ts`), Rust (`crates/ctxguard-core/src/redact.rs`), Go proxy (`go-proxy/internal/align/align.go`), and Python SDK (`sdks/python/ctxguard/client.py`) so env-prefixed keys (`MY_SERVICE_API_KEY=`, `AWS_SECRET_ACCESS_KEY=`, `DATABASE_PASSWORD=`) and JSON objects (`{"api_key":"..."}`, `{"password":"..."}`) redact consistently across all engines. *(Credited to Rein.)*
- **Dependency Hygiene**: Added `hono >= 4.13.26` override and updated `package-lock.json` (`GHSA-fchq-xxfc-3c5m`).

## [0.1.7] - 2026-12-18
- Added `--all-users` MDM fleet auto-discovery (`discoverMultiUserHomes`, `discoverMultiUserFleet`) and global IDE wiring to `ctxguard init` (`src/integrations/fleet.ts`, `src/cli/commands.ts`).

## [0.1.6] - 2026-12-16
- Defaulted cloud control plane endpoint to `https://shield.ritualdev.in`, added zero-touch MDM `enroll.json` discovery (`/etc/ritualdev/enroll.json` and `%ProgramData%\RitualDev\enroll.json`), and applied returned org `ctxguard.toml` policy bundles on `login`/`sync`.

## [0.1.5] - 2026-12-14
- Added `bench --sample --markdown` shareable context savings summary card and refined the post-benchmark onboarding CTA.
- Added `verify:pack` script (`npm run build && npm test && npm pack --dry-run`) and unit test coverage for `bench --sample --markdown`.

## [0.1.4] - 2026-12-14
- Synchronized package, Rust workspace, Python SDK, MCP `server.json`, CLI `--version`, and documentation metadata to `0.1.4`, backed by `scripts/verify-version-sync.mjs`.
- Fixed Rust `1.100.0` `clippy -D warnings` lints (`audit.rs`, `diagnostics.rs`, `lib.rs`) and Cargo `homepage` warning.
- Eliminated OpenSSF Scorecard `Pinned-Dependencies` alerts (`#34`, `#35`) in release workflows and added `CONTRIBUTING.md` and `CODEOWNERS`.

## [0.1.3] - 2026-12-08
- Fixed CodeQL and OpenSSF Scorecard security findings (`ctxguard#23`).
- Hardened release CI workflows with least-privilege permissions, clean-environment npm tarball / Python venv verification, and sanitized `welcome-contributor.yml`.
- Documented explicit Threat Model & Boundaries in `SECURITY.md` and registry parity notes in `README.md`.
