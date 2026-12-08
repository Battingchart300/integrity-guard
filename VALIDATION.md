# Release gate — not yet executed

The available source was the prior hardened v0.1 archive, not a separate verified checkout with Cargo.lock. Applied the two requested v0.1 source fixes only in the accompanying fixed-source archive. Rust/Cargo/rustfmt/Clippy were absent and DNS resolution for static.rust-lang.org and index.crates.io failed. No genuine Cargo.lock or compiler/test results can be supplied. Do not tag either archive as verified until these commands succeed.

## Stage 1 — fixed v0.1 source archive

Extract `integrity-guard-v0.1-fixed-source.zip`, enter its root and run on stable Rust:

```sh
cargo fmt --all
cargo generate-lockfile
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Require 17 tests on Unix (14 on Windows due to the three existing Unix-only tests). Commit Cargo.lock and formatting changes. The two requested fixes are the only source edits in this stage. If any gate fails, stop and fix v0.1 before accepting v0.2.

## Stage 2 — v0.2 candidate

Extract this archive. Carry forward verified v0.1 formatting and the verified v0.1 Cargo.lock, then update the lockfile for the new manifest (do not reuse a stale v0.1 lockfile as a v0.2 lockfile).

```sh
cargo generate-lockfile
cargo fmt --all
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

Commit the genuine v0.2 Cargo.lock. Expected tests: 31 on Unix and 27 on Windows, not measured here. Run both OS targets with synthetic fixtures only, and use an unprivileged Unix runner for permission checks. CI requires a committed lockfile and runs audit/SBOM. Do not lower existing lint severity to force a pass. Review actual results before publishing.
