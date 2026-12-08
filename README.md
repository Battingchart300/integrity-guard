# IntegrityGuard v0.2.0 — Integrity Engine

Local, offline, read-only file integrity monitor by **PTS6845** ([portfolio](https://battingchart300.github.io)). MIT license. Rust application source only; no Python, TypeScript, Tauri or AI. Not an antivirus or an atomic filesystem snapshot.

## Build and verification

**Source candidate, not a verified release.** The authoring environment lacked Rust, Cargo, rustfmt and Clippy; toolchain/dependency download failed at DNS. Cargo.lock is not supplied because it could not be generated. Generate and commit a real lockfile before publishing. See [VALIDATION.md](VALIDATION.md) for the two-stage release gate.

```sh
cargo generate-lockfile
cargo fmt --all
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

Run on Windows 11 and Linux using stable Rust. Cargo requires dependencies for the initial build; runtime is offline. Build a binary per OS. CI also runs dependency auditing, SBOM generation and coverage. Tests use synthetic fixtures only.

## Usage

From the repository directory, with `examples/test-folder` containing synthetic data:

```sh
cargo run -- --help
cargo run -- --version
cargo run -- scan examples/test-folder
cargo run -- baseline create examples/test-folder -o baseline.json
cargo run -- baseline verify examples/test-folder --baseline baseline.json
```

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
| 0 | Scan complete, baseline created, verification has no changes, or help/version |
| 1 | Fatal error, including invalid baseline JSON, path or ordinary I/O |
| 2 | Invalid CLI arguments |
| 3 | Partial scan; no baseline publication or verification verdict |
| 4 | Baseline command log failure or inability to write terminal error |
| 5 | Verification completed and changes detected |

The unchanged legacy `scan` handler still maps most log I/O failures to 1 if it can emit an error diagnostic; 4 is used if that diagnostic fails. This discrepancy with the requested generalized code-4 contract is documented instead of silently changing v0.1 behavior.

Logging uses `log::Level` with a fallible direct console/file sink. A unique per-run log is created outside the monitored root (working directory or OS temp directory). Logs include paths, errors and summary counts, not monitored contents or raw corrupted JSON. Paths and hashes may still be sensitive. No automatic log cleanup is included.

## Security limitations

Unsigned JSON can be manipulated by anyone with write access; format validation is not authentication. Store baselines in a trusted directory. No signature, encrypted storage, configuration, watchers, rules, GUI/TUI, API or AI in v0.2. The scanner is not an isolation boundary and does not guarantee defense against malicious filesystem races. See [THREAT_MODEL.md](THREAT_MODEL.md) and [TEST_PLAN.md](TEST_PLAN.md).
