# Changelog

## 0.2.0 — Integrity Engine (unverified source candidate)

- Create and verify metadata-only JSON baselines using the unchanged streaming scanner.
- Deterministic UNCHANGED, MODIFIED, CREATED, DELETED statuses and summary counts; exit 5 on detected changes.
- Strict version/schema/root validation, rejection of duplicate paths, safe non-overwriting publication outside the root.
- Partial scans do not publish or report definitive deletions. Distinct baseline log failure exit code 4.
- 14 new regression tests authored (one Unix-only), with old version assertion updated to follow package metadata.
- Cargo format, Clippy, tests, release build and lockfile generation still pending.

## 0.1.0 — Rust Core (hardened rewrite)

- Recursive regular-file scanner, streaming SHA-256, CLI help/version.
- Checked buffer access and counters, explicit partial/fatal scan outcomes.
- Fallible console/file logging, per-run log outside monitored tree.
- Synthetic fixtures, behavioral tests, lint gates, CI audit and SBOM.
- Requested maintenance fixes: crate documentation backticks and platform-specific link/reparse boolean expression. Actual v0.1 verification still pending in this environment.
