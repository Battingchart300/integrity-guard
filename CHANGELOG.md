# Changelog

## 0.1.0 — Rust Core (unreleased, hardened rewrite)

- Recursive regular-file scanner, streaming SHA-256, CLI help/version.
- Checked buffer access and counters, explicit partial/fatal scan outcomes.
- Fallible console/file logging, per-run log outside monitored tree.
- Synthetic fixtures, behavioral tests, lint gates, CI audit and SBOM.
- Verified live on Linux 2.12.2026: `cargo fmt --check`, `cargo clippy --all-targets --all-features --locked -- -D warnings`, `cargo test` 17/17, release build (binary 1,1 MB), live scan exit 0; `Cargo.lock` included.
