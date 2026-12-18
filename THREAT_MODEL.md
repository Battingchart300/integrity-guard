# Step 0 — Threat model (v0.1)

## Scope and trust boundaries
Local, explicitly selected test folder; read-only enumeration and hashing. Trust the OS, compiler and installed dependencies. Treat path names, metadata and file bytes as untrusted. Output and logs contain sensitive metadata; no file content is stored. The scanner is not an isolation boundary and does not run with elevated privileges.

| Risk | Mitigation | Residual risk |
|---|---|---|
| Links redirect traversal | Skip symlinks, Windows reparse points and special files | TOCTOU, ancestor links, mount points and hard links are not fully contained |
| Files change during reads | Compare size and mtime before/after, reject detected changes | Same-size/timestamp-preserving changes and concurrent replacement may go unnoticed |
| Permission and I/O failures | Typed I/O errors; counted partial results; nonzero exit | Root failure stops scan; unreadable data cannot be verified |
| Malformed paths / terminal escape characters | Native PathBuf and debug-escaped display | OS-specific names and log privacy need validation |
| Resource exhaustion | Iterative traversal, fixed-size stream buffer, streamed output | Pending directories, huge files, slow disks or concurrent replacement can still exhaust or stall resources |
| Log clobbering | Unique new log outside the resolved root | Permissions, disk failure, concurrent directory replacement, privileged attackers |
| Log write or output failure | Propagate write/flush errors and fail | Flush is not a guarantee of persistence through power loss |
| Supply chain | Upstream crates, CI audit and SBOM, forbid unsafe in owned code | Transitive code not reviewed here; lockfile/audit must be generated and verified |

Non-goals: malicious filesystem race isolation, ransomware prevention, privileged adversaries, snapshot consistency, immutable logging, identity attribution, network scanning. Test only synthetic fixtures. Future versions revisit this model as trust boundaries expand.

# v0.2 — Baseline trust boundary

The new baseline file is untrusted metadata input until parsed and validated; it is **not authenticated**. The baseline location and the user's chosen root are still trusted configuration choices. No encryption or signing at this stage.

| Risk | Mitigation | Residual risk |
|---|---|---|
| Malformed JSON or schema | Strict fields, schema version, valid SHA-256 and timestamps, no raw parser contents in errors | Valid but malicious metadata can still mislead |
| Duplicate or unsafe paths | Relative native path validation and uniqueness checks; baseline entries never used to open monitored files | Case-sensitive comparison may differ from filesystem identity |
| Wrong root | Compare canonical root to recorded root | Root replacement or aliases over time are not detected |
| Incomplete scan mistaken for deletion | Abort verdict and publication on any child scan error | Intentional exclusions remain outside the regular-file view |
| Baseline self-inclusion or overwrite | Require resolved parent outside root; publish new file only | Hard links, hostile directory races, filesystem aliases and directory durability not fully covered |
| Input size or memory exhaustion | 64 MiB JSON file limit, streaming file hashing | In-memory metadata and parsing can consume significantly more memory; very large scans may exhaust resources |
| Log or stdout failures | Fallible writes; nonzero exit; baseline commands return 4 for log failure | Baseline publication or partial stdout output may have occurred before a later failure |
| Tampered baseline | No cryptographic authentication yet; user keeps trusted copy | An attacker with write access can forge valid baseline JSON; signatures planned for v0.7 |

Comparison is based solely on path, size and digest; mtime-only differences do not trigger MODIFIED. The application does not infer rename identity or monitor real-time changes. Tests are limited to synthetic temporary folders.

## v0.3 — Configuration trust boundary

An operator-selected JSON file controls the monitored directories and exclusions. Keep it with the baseline in a trusted location. Both documents expose filesystem metadata and neither is authenticated.

| Risk | Mitigation | Residual risk |
|---|---|---|
| Malformed config or path | Bound config reads to 1 MiB, reject unknown fields and invalid globs, canonicalize selected folders and reject duplicates | An authorized config editor can still choose unintended folders or exclusions |
| Exclusions hide integrity changes | Apply identical filters before hashing and require matching roots and settings for configured verification | Excluded names, pruned subtrees and paths oversized in either view have no verdict |
| A baseline or log is captured by its own scan | Resolve paths and require baseline and log locations outside all monitored roots | Relies on a stable, user-controlled filesystem and inherits ancestor link and race limitations |
| Failure in one monitored root | Validate roots before scanning and publish one complete document after all scans succeed | The underlying per-root scans run sequentially and are not a point-in-time filesystem snapshot |
| Untrusted config values reach diagnostics | Generic config parse and validation diagnostics avoid echoing raw JSON. Path rendering escapes control characters | Logs can disclose monitored paths and skip categories |

## v0.4 — Secure storage trust boundary

History contains paths, counts, hashes, statuses and sizes. The OS account,
keyring session and native SQLCipher/OpenSSL dependencies are trusted.

| Risk | Mitigation | Residual risk |
|---|---|---|
| Offline inspection of the database | SQLCipher encrypts history and rollback journals with a per-database key stored in the OS keyring | File names and sizes remain visible. An unlocked OS account or compromised process can read history. |
| Missing key or wrong key | Fail closed, require SQLCipher support and validate existing databases before schema changes | Losing the keyring entry can make the database unrecoverable. Moving the file changes the lookup path. |
| Corruption, interrupted migration or concurrent provisioning | Integrity check, transactional schema migration and an adjacent filesystem lock | Recovery relies on SQLite and the host filesystem. A database and its separate JSON baseline have separate commit boundaries. |
| Sensitive data in diagnostics | Generic storage errors, no file contents in events, no key in application logs or config | Console logs and unsigned JSON baselines continue to expose filesystem metadata. Keep them in trusted locations. |
| Storage artifacts influence monitoring | Database and its sidecars are kept outside monitored roots | The implementation inherits filesystem identity and path replacement limitations. |

## v0.5 — Real-time monitoring trust boundary

The application trusts native filesystem notifications and the selected profile. It records file identity by path and compares SHA-256 and size against the last observed state. Only digests and metadata reach storage.

| Risk | Mitigation | Residual risk |
|---|---|---|
| Queue overflow or broken registration | Bound queues, check backend errors and loss flags, verify root identity, record `MONITORING_GAP` with UTC start and end | Silent OS or filesystem omissions can remain unknown. Periodic reconciliation can recover durable changes. |
| Burst writes and rename ambiguity | Coalesce per path and compare the observed final state. Old and new paths are handled independently. | Transient changes can disappear within a debounce window. Timestamp precision does not establish the exact onset of backend loss. |
| A notification points outside the root | Require normal relative components, apply configured filters, skip links and reparse points and disable link following where supported by the backend. | Filesystem path checks and opens can race. Scope is user-controlled local folders. |
| Interrupted shutdown or history I/O failure | Close the notification queue, flush pending changes and commit the stop marker on cooperative shutdown. Log a detected gap even if it cannot be recorded in history. | A forced process kill, system crash or unavailable database can prevent a durable record. |
| Late or unreadable file observations | Retry failed targeted observations once. Keep the previous state after partial scheduled scans. Persistent targeted failures stop the watcher with a gap. | Hashing can delay processing during slow I/O. The inventory and scheduled scans are sequential observations. |
