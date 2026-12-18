# IntegrityGuard v0.5.0 validation

Linux x86_64, Rust 1.100.1. All filesystem tests used synthetic fixtures.

| Check | Result |
|---|---|
| `cargo fmt --all` and `cargo fmt --check` | Passed |
| `cargo clippy --all-targets --locked -- -D warnings` | Passed |
| `cargo test --locked` | 56 passed, 0 failed. Five ignored entries are child-process entry points used by the integration tests. |
| `cargo build --release --locked` | Passed |
| `cargo audit` | Passed with four inherited maintenance advisories. No vulnerability reported after the SQLCipher dependency update. |
| `cargo deny --locked check` | Passed. The policy records the existing Chrono maintenance advisory and the bundled SQLCipher source package's license exceptions. |
| `cargo cyclonedx --format json` | Generated the JSON SBOM |
| `cargo bench --locked --bench watcher -- --quick` | About 4.6 ms for startup, inventory, and stop with 100 synthetic 4 KiB files |

The production executable returned exit 1 and did not create a database with an unavailable Linux Secret Service. Integration tests exercised successful encrypted writes using test-only keys and verified clean SIGINT and SIGTERM shutdown. A synthetic schema v2 database created with SQLCipher 4.6.1 was opened through the v0.5 CLI test adapter and retained its scan record. The updated dependency uses SQLCipher 4.20.0 with SQLite 3.54.1.

Cross-check, Clippy and test executable linking succeeded for `x86_64-pc-windows-gnu` with LLVM-MinGW. The Windows test executables require a native runner for runtime validation.

Successful access to a desktop keyring and native Windows execution still require verification. The GitHub Actions workflow includes Windows and Linux runners. The ZIP contains source and a locked dependency set for the release.
