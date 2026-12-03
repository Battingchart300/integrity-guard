# IntegrityGuard v0.1.0 — Rust Core

Local, offline, read-only file integrity scanner. Written by **PTS6845** ([portfolio](https://battingchart300.github.io)). MIT license. This is the first development release, not an antivirus or a complete FIM platform.

## Run (Windows 11 / Linux, stable Rust)

```sh
cargo run -- --help
cargo run -- --version
cargo run -- scan examples/test-folder
cargo test
```

Only use synthetic fixtures for development tests. Do not test against real system directories. After installing dependencies, the scanner needs no network. Cargo may need network access for the initial build.

`scan` emits one record per readable regular file to stdout: path (debug escaped), byte size, modified time and SHA-256. It streams contents into the upstream `sha2` implementation without retaining or persisting contents. Order is unspecified; it is not a baseline or a snapshot. Symlinks, Windows reparse points and special files are intentionally skipped. Errors in individual child entries are logged and counted, and scanning continues. Root, output and logging failures terminate the scan. Metadata size and modification time are checked before and after hashing, but this cannot prove an atomic snapshot.

Logging uses `log::Level` with an explicit fallible console/file sink instead of a global logger that may silently discard write errors. A new random-named `integrityguard-*.log` file is created outside the monitored root, in the working directory or the OS temporary directory if necessary. Its location is printed to stderr. Logs contain paths, diagnostics, timestamps and counts, not file contents; paths may still be sensitive. No automatic log cleanup is included in v0.1.

| Code | Meaning |
|---|---|
| 0 | Scan complete under the stated exclusion policy; also help/version |
| 1 | Fatal root, I/O or logging failure |
| 2 | Invalid CLI arguments |
| 3 | Partial scan: child I/O errors were reported |
| 4 | Fatal failure and terminal diagnostic could not be written |

## Quality gates

```sh
cargo generate-lockfile
cargo fmt --all
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
cargo build --release --locked
cargo audit
cargo cyclonedx --format json
cargo llvm-cov --all-features --summary-only
```

Install optional cargo subcommands separately (`cargo-audit`, `cargo-cyclonedx`, `cargo-llvm-cov`). Commit the generated Cargo.lock before publishing. Build a binary on each target OS; the release output is `target/release/integrityguard` (or `.exe`).

**Validation status:** source prepared and statically inspected; Rust/Cargo/rustfmt/Clippy and dependencies were not available in the authoring environment. CI is configured but not executed. No measured test or coverage result is claimed. Windows reparse-point behavior and platform support require actual tests. See [THREAT_MODEL.md](THREAT_MODEL.md) and [TEST_PLAN.md](TEST_PLAN.md).

Out of scope: baselines, databases, configuration, watchers, GUI/TUI, API, signatures, detection rules and AI.
