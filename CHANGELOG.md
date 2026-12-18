# Changelog

## 0.5.0 — Real-Time Monitor

- Added profile-based `watch` using native notifications on Linux and Windows, SHA-256 change detection and configurable per-path debounce.
- Added periodic reconciliation, independent events for rename paths, encrypted monitoring gaps, and graceful signal shutdown.
- Existing configs and JSON baselines remain readable. Existing encrypted history migrates additively on open.
- Updated bundled SQLCipher to 4.20.0 with SQLite 3.54.1 to address RUSTSEC-2026-0459.
- Added synthetic integration tests and a Criterion benchmark for startup and shutdown.

## 0.4.0 — Secure Storage

- Added encrypted scan history and file events through rusqlite with bundled SQLCipher.
- Added per-database OS keyring storage, fail-closed key handling, and transactional schema migration.
- Added `history`, `--limit`, and database path overrides. JSON baseline formats remain compatible.
- Added tests with synthetic folders and temporary, test-only keys.

## 0.3.0 — Configuration

- Added versioned JSON config, default and strict example profiles, and support for multiple monitored folders.
- Added extension, basename glob and size filtering for scan and both baseline commands. Filtered entries count as skipped.
- Configured baselines publish atomically as one file, with per-root comparison results and matching filter settings required at verification.
- Existing commands continue to support the v0.2 baseline format.
- Added synthetic configuration integration tests.

## 0.2.0 — Integrity Engine (verified on Linux)

- Create and verify metadata-only JSON baselines using the unchanged streaming scanner.
- Deterministic UNCHANGED, MODIFIED, CREATED, DELETED statuses and summary counts; exit 5 on detected changes.
- Strict version/schema/root validation, rejection of duplicate paths, safe non-overwriting publication outside the root.
- Partial scans do not publish or report definitive deletions. Distinct baseline log failure exit code 4.
- 14 new regression tests authored (one Unix-only), with old version assertion updated to follow package metadata.

## 0.1.0 — Rust Core (hardened rewrite)

- Recursive regular-file scanner, streaming SHA-256, CLI help/version.
- Checked buffer access and counters, explicit partial/fatal scan outcomes.
- Fallible console/file logging, per-run log outside monitored tree.
- Synthetic fixtures, behavioral tests, lint gates, CI audit and SBOM.
- Requested maintenance fixes: crate documentation backticks and platform-specific link/reparse boolean expression. Actual v0.1 verification still pending in this environment.
