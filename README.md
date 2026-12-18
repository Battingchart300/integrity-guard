# IntegrityGuard v0.5.0 — Real-Time Monitor

![version](https://img.shields.io/badge/version-0.5.0-blue) ![license](https://img.shields.io/badge/license-MIT-green) ![offline](https://img.shields.io/badge/offline-yes-lightgrey)

Local, offline, read-only file integrity monitor by **PTS6845** ([portfolio](https://battingchart300.github.io)). MIT license. The application is written in Rust. The bundled SQLCipher and OpenSSL libraries contain native C code.

## Build and verification

The repository includes `Cargo.lock`. Use the locked dependency set for verification and release builds.

```sh
cargo fmt --all
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

Run on Windows 11 and Linux using stable Rust. Cargo requires dependencies for the initial build; runtime is offline. Build a binary per OS. CI also runs dependency auditing, SBOM generation and coverage. Tests use synthetic fixtures only.

The bundled native dependencies require a C toolchain and Perl with core modules. On Linux, also install Make. On Windows MSVC, use the Visual Studio C++ build tools and a native Perl such as Strawberry Perl available on PATH. Linux runtime requires an unlocked desktop Secret Service over the user session D-Bus. Windows uses Credential Manager and macOS uses Keychain.

## Usage

From the repository directory, with `examples/test-folder` containing synthetic data:

```sh
cargo run -- --help
cargo run -- --version
cargo run -- scan examples/test-folder
cargo run -- baseline create examples/test-folder -o baseline.json
cargo run -- baseline verify examples/test-folder --baseline baseline.json
```

### Real-time monitoring

```sh
cargo run --locked -- watch --config config.json --profile default --interval 300
cargo run --locked -- watch --config config.json --interval 0
cargo run --locked -- history --config config.json
```

Wait for `Watch ready`. From another terminal, create, edit, rename and remove a synthetic text file in `examples/test-folder`. Leave a second between edits if you want to see each transition. Press Ctrl+C to commit pending observations and stop. Linux also handles SIGTERM. The encrypted database must open through the OS keyring before the watcher starts.

Each profile can have an optional `"watch": {"interval_seconds": 300, "debounce_ms": 1000}` object. Both fields are optional. `--interval` overrides the configured interval. An interval of zero disables periodic reconciliation. The initial inventory still runs to establish the in-memory reference. Config schema 1 files from v0.3 and v0.4 work as-is.

- Ordinary notifications hash the affected regular file only. Directory creation and rename can require scanning the affected subtree. Scheduled scans reconcile all configured roots.
- Changes are computed from the final observed SHA-256 and size after the debounce window. A rename to a new path produces `DELETED` and `CREATED`. Replacing an existing path can produce `MODIFIED`. Events are independent by path.
- Watch batches and scan markers use the existing encrypted history. Opening a v0.4 database adds the `watch_gaps` table transactionally under schema v2. The `history` command prints both UTC timestamps and the reason for each gap.
- Loss reported by the native backend, queue overflow, root replacement, and persistent single-path read failures stop monitoring with exit 1 after recording `MONITORING_GAP` when history is writable. The gap covers the last known healthy observation through termination. Start a new session to re-establish monitoring.
- Debounce can hide transient changes that return to the same state. The monitor cannot record an interval after a hard kill, power loss, or loss of the database. A partial scheduled scan logs its errors and retains the previous state.

Run the Criterion startup and shutdown benchmark with `cargo bench --locked --bench watcher`. It creates 100 disposable 4 KiB synthetic files and uses a test-only encryption key.

### Encrypted history

```sh
cargo run -- scan --config config.json
cargo run -- history --config config.json --limit 10
cargo run -- baseline create examples/test-folder -o baseline.json --db custom.db
cargo run -- baseline verify examples/test-folder --baseline baseline.json --db custom.db
cargo run -- history --db custom.db
```

History defaults to `integrityguard.db` beside the supplied config. In positional mode it defaults to the working directory, or the monitored root’s parent if the working directory is monitored. Use `history --db <path>` for a database outside the working directory, or `history --config <path>` to locate the database beside a config. The history command lists newest scans first and defaults to 20 results. Place the database outside all monitored folders and separate from the JSON baseline.

The OS keyring stores a randomly generated 256-bit secret per database path. The database and its SQLCipher journals store encrypted history. Keep the database at its original path and preserve access to the corresponding keyring entry. Missing or unavailable keys, wrong keys, invalid schemas, corruption and plaintext database files fail with exit 1. Existing files are preserved. The adjacent empty `.lock` file coordinates provisioning and migration across processes.

Each operation that starts scanning records one history row. Multi-root profiles aggregate counts into that row and list all roots. Events record paths, statuses, available SHA-256 hashes, and sizes. A partial baseline scan records its counts without emitting verification events or publishing a baseline. History writes are transactional. JSON baseline publication is a separate filesystem operation, so an encrypted history write failure can occur after baseline creation. Legacy and configured JSON baselines retain their existing formats and are read directly during verification.

Schema v1 migrates to v2 on open. The migration adds event sizes and an event index, preserving existing records with an unknown size.

### Configuration profiles

The repository includes [config.json](config.json) with `default` and `strict` profiles for the bundled synthetic fixture.

```sh
cargo run -- scan --config config.json
cargo run -- scan --config config.json --profile strict
cargo run -- baseline create --config config.json
cargo run -- baseline verify --config config.json
```

| Field | Meaning |
|---|---|
| `version` | Config schema version, currently `1`. |
| `profiles` | Map of named profiles. The `default` profile is required and selected when `--profile` is omitted. |
| `folders` | Nonempty list of real directories in each profile. Relative paths resolve from the config file’s directory. The selected profile’s roots must exist and canonicalize to distinct paths. |
| `include_extensions` | Optional case-insensitive extension allowlist without leading dots, for example `["txt"]`. Omit it or use `[]` to include all extensions. |
| `exclude_patterns` | Optional case-sensitive filename and directory-name globs, such as `*.tmp` or `draft?`. Match basenames at any depth. Each matched directory is skipped once and its subtree is pruned. |
| `max_file_size` | Optional inclusive maximum file size in bytes. Omit it or use `null` for no limit. |

Configured scans, baseline operations and the watcher apply the profile filters before hashing. The logs count each skipped file or pruned directory per monitored root. Basename globs match Unicode names. Paths with non-Unicode names are subject to the existing baseline path validation. Invalid config JSON, unknown profiles, invalid globs and invalid selected roots exit with code 1.

Configured baseline commands use `baseline.json` in the working directory by default. Use `-o` for create and `--baseline` for verify to select another path outside every monitored root. The configured format stores one snapshot per canonical root in a single JSON file. Verification requires the same roots and filter settings and reports counts per root. Any detected change returns exit 5. A file above the configured size limit in either snapshot is omitted from comparison. Any partial scan prevents publication and a verification verdict.

Existing positional commands continue to create and verify v0.2 baseline files. To start using profiles for an existing folder, create a configured baseline at a new path and verify it with the same configuration.

### Positional folder mode

The `scan` command retains its v0.1 implementation and output. It emits path, byte size, modified time and SHA-256 for each readable regular file. It streams file bytes into `sha2`, never retaining or persisting contents. Symlinks, Windows reparse points and special files are intentionally skipped. Individual child I/O errors are logged and counted; root/callback failures abort. The scanner checks size and mtime before/after hashing but cannot guarantee atomic snapshots.

`baseline create` writes a complete metadata-only snapshot to a **new** file outside the monitored root. It never overwrites a previous baseline. The parent must exist. A partially successful scan does not publish a baseline. The completed temporary file is flushed and synced before publication; directory durability is not guaranteed. A subsequent output or log failure can occur after publication, so inspect the output file before retrying.

`baseline verify` loads an existing baseline outside the root, checks its schema and root, then rescans. It does not update the baseline. A malformed, unsupported or mismatched baseline is fatal. Partial scans never produce definitive statuses, because missing records might be unreadable rather than deleted.

```text
UNCHANGED  path="sample.txt"
MODIFIED   path="nested/notes.txt"
CREATED    path="new.txt"
DELETED    path="old.txt"
UNCHANGED=1 MODIFIED=1 CREATED=1 DELETED=1
```

Illustrative output only; actual per-path lines use a tab, native path spelling and escaped debug display, in sorted path order.

| Status | Meaning |
|---|---|
| UNCHANGED | Same path, SHA-256 and size; mtime alone does not count as a modification |
| MODIFIED | Same path with different SHA-256 or size |
| CREATED | Path now present under the regular-file inclusion policy |
| DELETED | Previously recorded path no longer included in a complete scan |

Rename is always represented as DELETED + CREATED; no move inference. A regular file replaced by an intentionally excluded link/special file is also no longer present in the regular-file view. Baseline paths are native relative paths; a non-UTF-8 path is fatal to the baseline operation rather than silently mangled. Baselines are bound to their canonical root, not portable across relocated roots or OSes.

## JSON schema (format version 1)

```json
{
  "version": 1,
  "created_utc": "2026-11-30T12:00:00Z",
  "root": "/synthetic/fixture",
  "files": [
    {
      "path": "sample.txt",
      "size": 3,
      "mtime": {"seconds": 1796040000, "nanoseconds": 0, "before_epoch": false},
      "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    }
  ]
}
```

Example only. `version` is the schema version, not the application version. `created_utc` is RFC 3339 UTC. `mtime` is the duration from the Unix epoch, with `before_epoch` indicating direction. Each file has only the four specified fields. Duplicate paths, unsafe relative paths, unknown fields, invalid digests/timestamps and unsupported versions are rejected. The JSON input/output file size is limited to 64 MiB. Metadata collection itself remains memory-resident and is not bounded by that limit before serialization. File contents are streamed and never included in the baseline.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan complete, baseline created, verification has no changes, watch stopped cleanly, or help/version |
| 1 | Fatal error, including a failed watcher, unavailable keyring, invalid baseline JSON, path or ordinary I/O |
| 2 | Invalid CLI arguments |
| 3 | Partial scan; no baseline publication or verification verdict |
| 4 | Baseline command log failure or inability to write terminal error |
| 5 | Verification completed and changes detected |

The unchanged legacy `scan` handler still maps most log I/O failures to 1 if it can emit an error diagnostic; 4 is used if that diagnostic fails. This discrepancy with the requested generalized code-4 contract is documented instead of silently changing v0.1 behavior.

Logging uses `log::Level` with a fallible direct console/file sink. A unique per-run log is created outside the monitored root (working directory or OS temp directory). Logs include paths, errors and summary counts, not monitored contents or raw corrupted JSON. Paths and hashes may still be sensitive. No automatic log cleanup is included.

## Security limitations

Unsigned JSON can be manipulated by anyone with write access; format validation is not authentication. Store baselines in a trusted directory. Both legacy and configured baselines remain unsigned JSON. The scanner is not an isolation boundary and does not guarantee defense against malicious filesystem races. See [THREAT_MODEL.md](THREAT_MODEL.md) and [TEST_PLAN.md](TEST_PLAN.md).

---

Made by PTS6845 — https://battingchart300.github.io

## Why this exists

If a file changes and nobody notices, every backup and audit after that point is built on sand. IntegrityGuard watches files locally and records changes in encrypted storage, so tampering leaves evidence.

**Design choices:** Rust for a single fast binary, SQLCipher for encrypted history, fully offline and read-only toward the watched files. No cloud, no account.

**Hardest part:** storing the encryption key safely on Windows — solved through the OS keyring instead of a key file sitting next to the database.

Made by PTS6845 — https://battingchart300.github.io/
