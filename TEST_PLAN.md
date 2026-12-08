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

Not yet verified: Windows-specific links and ACLs, concurrent replacement, actual log disk-full failures, OS-specific resource bounds, coverage baseline/final, mutation testing. No unsafe owned code, no need for Miri at this stage. Coverage is a diagnostic map, not a release metric. All tests are written, not run; privileged Unix execution may skip the permission assertion with a diagnostic. CI must pass before publishing.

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
