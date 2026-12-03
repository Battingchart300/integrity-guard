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
