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
