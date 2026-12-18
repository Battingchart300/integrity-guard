# Skill-based validation plan

Applied from the uploaded `rust_skills` archive: `rust-hardening` (checked arithmetic, checked indexing, explicit failure propagation, lint gates, scoped test exceptions) and `rust-coverage-meaningful-tests` (behavioral oracles, error categories, boundary cases). FFI, real-time and C++ port-conformance skills are out of scope. No third-party skill scripts executed.

| Target | Risk / oracle | Test |
|---|---|---|
| SHA-256 | Fixed external known vectors, empty and multiple buffers | integrity.rs |
| Reader errors | Exact PermissionDenied, invalid length, retry interrupted read | integrity.rs |
| Directory traversal | Nested file membership, size, hash, unchanged bytes/mtime | scanner.rs |
| Root validation | Missing vs invalid input, empty folder | scanner.rs |
| Child errors | Partial status and continued scan (Unix, nonprivileged only) | scanner.rs |
| Link exclusion | No traversal into sibling temporary directory (Unix) | scanner.rs |
| Callbacks | BrokenPipe cannot become successful scan | scanner.rs |
| CLI | Help/version, exit codes, actual hash, log and absence of content | cli.rs |

Not yet verified: Windows-specific links and ACLs, concurrent replacement, actual log disk-full failures, OS-specific resource bounds, coverage baseline/final, mutation testing. No unsafe owned code, no need for Miri at this stage. Coverage is a diagnostic map, not a release metric. Privileged Unix execution may skip the permission assertion with a diagnostic. CI must pass before publishing.

## v0.2 — Integrity Engine regression plan

| Target | Oracle |
|---|---|
| Unchanged + empty folder | Exit 0, exact four-way counts; baseline unchanged |
| Modified content | Exit 5 with same-size content change detected |
| Created / deleted | Exit 5 with correct independent counts |
| Rename | DELETED + CREATED, not MODIFIED |
| Mixed changes | Exact sorted statuses and counts |
| mtime / size | mtime-only ignored; size-only difference detected |
| Corrupt JSON | Exit 1, no raw JSON contents in diagnostics |
| Invalid record | Reject duplicate path, traversal and invalid hash |
| Wrong root | Exit 1 |
| Publication | Outside root only, no overwrite of existing baseline |
| Partial scan (Unix) | Exit 3, no comparison output and no baseline publication; requires nonprivileged user |
| Callback error | BrokenPipe remains an error |
| Privacy | Exact four per-file fields, synthetic marker absent from baseline/logs |

Authored old tests: 17 on Unix, 14 on Windows (three Unix-only). New tests: 14 on Unix, 13 on Windows (one Unix-only). Expected totals: 31 Unix / 27 Windows, excluding doctests. Old test version assertion follows Cargo package version; no old test was removed. These are source counts, not PASS counts. Remaining untested cases include real Windows reparse/ACL behavior, forced log failure, crash durability and resource exhaustion. CI coverage remains unmeasured.

## v0.3 — Configuration integration tests

`tests/config.rs` exercises the real binary with disposable synthetic files and directories.

| Target | Expected behavior |
|---|---|
| Config and profiles | Relative roots resolve from the config directory. Default and strict profiles select their own folders. Unknown profiles exit 1 in all three commands. |
| Malformed input | Invalid JSON exits 1 without echoing input. Empty, missing or duplicated roots and invalid globs fail validation. Invalid create requests publish no baseline. |
| Extension and glob filters | Included files are hashed. Excluded files and pruned directories count as skipped. Changes to excluded files yield neither creation nor deletion. |
| Size cap | The limit is inclusive. Paths above the limit in either view remain outside the comparison. |
| Multiple roots | Same-named files in separate roots retain independent status. Reordering roots leaves verification valid. |
| Baseline safety | Create and verify reject baseline paths inside any monitored root. Changing filter settings blocks comparison. |
| Legacy regression | Run the existing positional CLI, baseline, comparison, hashing and scanner tests against v0.3. |

Run the example commands in [README.md](README.md) from a fresh copy with the bundled synthetic fixture. Run the locked checks on Linux and Windows in CI.

## v0.4 — Encrypted history integration tests

Use disposable synthetic folders, databases and test keys. Successful CLI tests
run the same argument parsing and command code in a test child process with a
temporary provider. The production binary always uses the OS keyring.

| Target | Expected behavior |
|---|---|
| Scan, baseline create and verify | One row per command and correct events, hashes and sizes. The database lacks the plaintext SQLite header. |
| Wrong key and invalid databases | Wrong-key, corrupt and plaintext inputs fail. Existing bytes are preserved. |
| Unavailable keyring | Exit 1 with no database or JSON baseline created. |
| Migration | Open an encrypted v1 fixture, preserve rows, add nullable event sizes and advance the version to 2. |
| History ordering and limit | Most recent scans first, explicit database override and exact limit. |
| Regression | Run the existing 42 tests and confirm legacy JSON verification remains independent of stored events. |

## v0.5 — Real-time monitor

Run `cargo fmt --all`, `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`, and `cargo build --release --locked`. The CI matrix runs on Windows and Linux. Use synthetic fixtures only.

| Target | Oracle |
|---|---|
| Native filesystem events | Assert statuses in logs and the encrypted event table after creation, SHA-256 modification, rename and deletion. |
| Debounce | Several rapid writes produce exactly one modification. An identical rewrite adds no row. |
| Periodic scans | A one-second interval emits a full-scan marker and a nonzero file count. CLI `--interval 0` suppresses periodic scans. |
| Lost root | A renamed root yields a fatal error and a persisted, ordered UTC interval with a reason. |
| Shutdown | Real SIGINT and SIGTERM on Linux exit zero and commit an event still inside the configured debounce window. Other automated tests exercise cooperative shutdown on both platforms. |
| Unavailable keyring | Exit 1 before monitoring starts and before a database is created. |
| Compatibility | Legacy profile defaults, configured filters and the existing encrypted-history and baseline suites. |

For the native Windows smoke test, run `watch` as a desktop user with Credential Manager, change a synthetic file, press Ctrl+C, inspect exit 0 and reopen the same profile with `history`. On Linux repeat with an unlocked desktop Secret Service. Automated successful history tests use temporary keys and do not exercise the desktop keyring.

Run `cargo bench --locked --bench watcher` for startup, the initial SHA-256 inventory and clean shutdown over 100 synthetic 4 KiB files.
