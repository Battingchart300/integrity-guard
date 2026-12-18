//! `SQLCipher` history and OS-backed database keys.

use crate::{compare::Counts, scanner::ScanSummary};
use chrono::{SecondsFormat, Utc};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

pub type Key = Zeroizing<[u8; 32]>;

#[derive(Debug)]
pub struct Scan {
    pub started_utc: String,
    pub root: String,
    pub summary: ScanSummary,
    pub changes: Counts,
}

impl Scan {
    #[must_use]
    pub fn new(root: String) -> Self {
        Self {
            started_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true),
            root,
            summary: ScanSummary::default(),
            changes: Counts::default(),
        }
    }
}

pub struct Event {
    pub path: String,
    pub status: &'static str,
    pub old_hash: Option<String>,
    pub new_hash: Option<String>,
    pub size: Option<u64>,
}

pub struct History {
    connection: Connection,
}

const CURRENT_SCHEMA: i64 = 2;
const CREATE_V1: &str = "
    CREATE TABLE schema_version (version INTEGER NOT NULL);
    INSERT INTO schema_version VALUES (1);
    CREATE TABLE scans (
        id INTEGER PRIMARY KEY, started_utc TEXT NOT NULL, root TEXT NOT NULL,
        files INTEGER NOT NULL, errors INTEGER NOT NULL, skipped INTEGER NOT NULL,
        unchanged INTEGER NOT NULL, modified INTEGER NOT NULL,
        created INTEGER NOT NULL, deleted INTEGER NOT NULL
    );
    CREATE TABLE events (
        id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id),
        path TEXT NOT NULL, status TEXT NOT NULL, old_hash TEXT, new_hash TEXT
    );";
const MIGRATE_V1: &str = "
    ALTER TABLE events ADD COLUMN size INTEGER;
    CREATE INDEX events_scan_id ON events(scan_id);
    UPDATE schema_version SET version = 2;";
const CREATE_WATCH_GAPS: &str = "
    CREATE TABLE IF NOT EXISTS watch_gaps (
        scan_id INTEGER PRIMARY KEY REFERENCES scans(id),
        ended_utc TEXT NOT NULL, reason TEXT NOT NULL
    );";
const SCAN_FIELDS: &str =
    "started_utc, root, files, errors, skipped, unchanged, modified, created, deleted";

fn failure(message: &'static str) -> io::Error {
    io::Error::other(message)
}

fn sql_error(_: rusqlite::Error) -> io::Error {
    failure("Encrypted history database could not be read or written")
}

/// Resolve the file override or the default next to the config (working directory
/// for positional commands). The database's parent must already exist.
///
/// # Errors
/// Returns an error if the path or parent is invalid.
pub fn database_path(config: Option<&Path>, override_path: Option<&Path>) -> io::Result<PathBuf> {
    let path = override_path.map_or_else(
        || {
            config
                .and_then(Path::parent)
                .unwrap_or_else(|| Path::new("."))
                .join("integrityguard.db")
        },
        Path::to_path_buf,
    );
    let name = path
        .file_name()
        .ok_or_else(|| failure("Expected a database file name"))?;
    let parent = path
        .parent()
        .filter(|part| !part.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(fs::canonicalize(parent)?.join(name))
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn os_key(path: &Path, create: bool) -> io::Result<Key> {
    let account = format!("{:x}", Sha256::digest(path.as_os_str().as_encoded_bytes()));
    let unavailable = |_| failure("OS keyring is unavailable");
    let entry = keyring::Entry::new("IntegrityGuard SQLCipher", &account).map_err(unavailable)?;
    match entry.get_secret() {
        Ok(secret) => {
            let secret = Zeroizing::new(secret);
            let mut key = Zeroizing::new([0; 32]);
            if secret.len() != key.len() {
                return Err(failure("Invalid history key in OS keyring"));
            }
            key.copy_from_slice(&secret);
            Ok(key)
        }
        Err(keyring::Error::NoEntry) if create => {
            let mut key = Zeroizing::new([0; 32]);
            getrandom::fill(&mut *key).map_err(|_| failure("Could not generate history key"))?;
            entry.set_secret(&*key).map_err(unavailable)?;
            Ok(key)
        }
        Err(keyring::Error::NoEntry) => Err(failure("History key is missing from the OS keyring")),
        Err(error) => Err(unavailable(error)),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn os_key(_: &Path, _: bool) -> io::Result<Key> {
    Err(failure("OS keyring is unavailable on this platform"))
}

fn regular_file(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && !crate::scanner::is_link_or_reparse(&meta) => Ok(Some(meta)),
        Ok(_) => Err(failure(
            "History database and sidecars must be regular files",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn setup_connection(path: &Path, key: &Key, new: bool) -> io::Result<Connection> {
    let mut connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(sql_error)?;
    connection
        .busy_timeout(Duration::from_secs(10))
        .map_err(sql_error)?;
    let cipher: String = connection
        .query_row("PRAGMA cipher_version", [], |row| row.get(0))
        .map_err(|_| failure("SQLCipher support is unavailable"))?;
    if cipher.is_empty() {
        return Err(failure("SQLCipher support is unavailable"));
    }
    let mut passphrase = Zeroizing::new(String::with_capacity(64));
    for byte in &**key {
        write!(*passphrase, "{byte:02x}").map_err(|_| failure("Could not encode history key"))?;
    }
    connection
        .pragma_update(None, "key", &*passphrase)
        .map_err(sql_error)?;
    drop(passphrase);
    connection
        .execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON; PRAGMA temp_store = MEMORY;",
        )
        .map_err(sql_error)?;
    if !new {
        let integrity: String = connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .map_err(sql_error)?;
        if integrity != "ok" {
            return Err(failure("Encrypted history database failed integrity check"));
        }
    }
    migrate(&mut connection, new)?;
    Ok(connection)
}

fn migrate(connection: &mut Connection, new: bool) -> io::Result<()> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sql_error)?;
    if new {
        transaction.execute_batch(CREATE_V1).map_err(sql_error)?;
    }
    let version: i64 = transaction
        .query_row("SELECT version FROM schema_version", [], |row| row.get(0))
        .map_err(sql_error)?;
    let versions: i64 = transaction
        .query_row("SELECT count(*) FROM schema_version", [], |row| row.get(0))
        .map_err(sql_error)?;
    if versions != 1 {
        return Err(failure("Invalid history schema version table"));
    }
    match version {
        1 => transaction.execute_batch(MIGRATE_V1).map_err(sql_error)?,
        CURRENT_SCHEMA => {}
        _ => return Err(failure("Unsupported history schema version")),
    }
    drop(
        transaction
            .prepare(&format!("SELECT id, {SCAN_FIELDS} FROM scans"))
            .map_err(sql_error)?,
    );
    drop(
        transaction
            .prepare("SELECT id, scan_id, path, status, old_hash, new_hash, size FROM events")
            .map_err(sql_error)?,
    );
    transaction
        .execute_batch(CREATE_WATCH_GAPS)
        .map_err(sql_error)?;
    transaction.commit().map_err(sql_error)
}

impl History {
    /// Open or provision an encrypted database using its OS keyring entry.
    ///
    /// # Errors
    /// Returns an error on keyring, database, schema or filesystem failure.
    pub fn open(path: &Path, create: bool) -> io::Result<Self> {
        Self::open_with_key(path, create, os_key)
    }

    /// Open history using the supplied key provider. The provider may provision
    /// a key only for a new database. The CLI always supplies the OS keyring.
    ///
    /// # Errors
    /// Returns an error on key, database, schema or filesystem failure.
    pub fn open_with_key(
        path: &Path,
        create: bool,
        key_provider: impl FnOnce(&Path, bool) -> io::Result<Key>,
    ) -> io::Result<Self> {
        let lock_path = sidecar(path, ".lock");
        let _lock_metadata = regular_file(&lock_path)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)?;
        lock.lock()?;
        for suffix in ["-journal", "-wal", "-shm"] {
            let _sidecar_metadata = regular_file(&sidecar(path, suffix))?;
        }
        let existing = regular_file(path)?;
        let new = existing.is_none();
        if new && !create {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "History database does not exist",
            ));
        }
        if existing.is_some_and(|meta| meta.len() == 0) {
            return Err(failure("Encrypted history database is empty or corrupted"));
        }
        let canonical;
        let path = if new {
            path
        } else {
            canonical = fs::canonicalize(path)?;
            &canonical
        };
        let key = key_provider(path, new)?;
        if new {
            let parent = path
                .parent()
                .ok_or_else(|| failure("Invalid database parent"))?;
            let temp = tempfile::NamedTempFile::new_in(parent)?;
            setup_connection(temp.path(), &key, true)?
                .close()
                .map_err(|(_, error)| sql_error(error))?;
            temp.persist_noclobber(path)
                .map_err(|error| error.error)?
                .sync_all()?;
        }
        let connection = setup_connection(path, &key, false)?;
        Ok(Self { connection })
    }

    /// Append a scan and its events in one transaction.
    ///
    /// # Errors
    /// Returns an error if any insert or the commit fails.
    pub fn record(&mut self, scan: &Scan, events: &[Event]) -> io::Result<()> {
        self.record_batch(scan, events, None)
    }

    pub(crate) fn record_gap(
        &mut self,
        scan: &Scan,
        ended_utc: &str,
        reason: &str,
    ) -> io::Result<()> {
        self.record_batch(scan, &[], Some((ended_utc, reason)))
    }

    /// Return the end and reason for a monitoring gap identified by its scan ID.
    ///
    /// # Errors
    /// Returns an error when the history query fails.
    pub fn gap_details(&self, scan_id: i64) -> io::Result<Option<(String, String)>> {
        self.connection
            .query_row(
                "SELECT ended_utc, reason FROM watch_gaps WHERE scan_id = ?1",
                [scan_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sql_error)
    }

    fn record_batch(
        &mut self,
        scan: &Scan,
        events: &[Event],
        gap: Option<(&str, &str)>,
    ) -> io::Result<()> {
        let transaction = self.connection.transaction().map_err(sql_error)?;
        transaction
            .execute(
                &format!("INSERT INTO scans ({SCAN_FIELDS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)"),
                params![
                    scan.started_utc,
                    scan.root,
                    scan.summary.files,
                    scan.summary.errors,
                    scan.summary.skipped,
                    scan.changes.unchanged,
                    scan.changes.modified,
                    scan.changes.created,
                    scan.changes.deleted
                ],
            )
            .map_err(sql_error)?;
        let scan_id = transaction.last_insert_rowid();
        if let Some((end, reason)) = gap {
            transaction
                .execute(
                    "INSERT INTO watch_gaps (scan_id, ended_utc, reason) VALUES (?1, ?2, ?3)",
                    params![scan_id, end, reason],
                )
                .map_err(sql_error)?;
            transaction
                .execute(
                    "INSERT INTO events (scan_id, path, status) VALUES (?1, ?2, 'MONITORING_GAP')",
                    params![scan_id, scan.root],
                )
                .map_err(sql_error)?;
        }
        {
            let mut insert = transaction.prepare(
                "INSERT INTO events (scan_id, path, status, old_hash, new_hash, size) VALUES (?1,?2,?3,?4,?5,?6)",
            ).map_err(sql_error)?;
            for event in events {
                insert
                    .execute(params![
                        scan_id,
                        event.path,
                        event.status,
                        event.old_hash,
                        event.new_hash,
                        event.size
                    ])
                    .map_err(sql_error)?;
            }
        }
        transaction.commit().map_err(sql_error)
    }

    /// List up to the requested number of rows, newest first.
    ///
    /// # Errors
    /// Returns an error if the query or row decoding fails.
    pub fn recent(&self, limit: u32) -> io::Result<Vec<(i64, Scan)>> {
        let mut statement = self
            .connection
            .prepare(&format!(
                "SELECT id, {SCAN_FIELDS} FROM scans
                 ORDER BY COALESCE(
                     (SELECT ended_utc FROM watch_gaps WHERE scan_id = scans.id),
                     started_utc
                 ) DESC, id DESC LIMIT ?1"
            ))
            .map_err(sql_error)?;
        let rows = statement
            .query_map([limit], |row| {
                Ok((
                    row.get(0)?,
                    Scan {
                        started_utc: row.get(1)?,
                        root: row.get(2)?,
                        summary: ScanSummary {
                            files: row.get(3)?,
                            errors: row.get(4)?,
                            skipped: row.get(5)?,
                        },
                        changes: Counts {
                            unchanged: row.get(6)?,
                            modified: row.get(7)?,
                            created: row.get(8)?,
                            deleted: row.get(9)?,
                        },
                    },
                ))
            })
            .map_err(sql_error)?;
        rows.collect::<Result<_, _>>().map_err(sql_error)
    }
}

/// Keep history and its SQLite sidecars outside monitored roots and separate
/// from a baseline input or output.
///
/// # Errors
/// Returns an error when a history path collides with a baseline or root.
pub fn validate_location(
    path: &Path,
    roots: &[PathBuf],
    baseline: Option<&Path>,
) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| failure("Missing history database parent"))?;
    if roots
        .iter()
        .any(|root| parent.starts_with(root) || path == root)
    {
        return Err(failure(
            "History database must be outside every monitored root",
        ));
    }
    let overlaps = |candidate: &Path| {
        baseline.is_some_and(|baseline| {
            if cfg!(windows) {
                baseline
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&candidate.to_string_lossy())
            } else {
                baseline == candidate
            }
        })
    };
    if overlaps(path)
        || [".lock", "-journal", "-wal", "-shm"]
            .iter()
            .any(|suffix| overlaps(&sidecar(path, suffix)))
    {
        return Err(failure(
            "History database and baseline paths must be separate",
        ));
    }
    Ok(())
}
