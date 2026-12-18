//! Storage and CLI tests with disposable encrypted files and temporary keys.
#![allow(clippy::unwrap_used, reason = "Test fixture setup and assertions")]

mod support;

use integrity_guard::storage::{History, Key};
use rusqlite::Connection;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

fn key() -> Key {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *bytes).unwrap();
    bytes
}

fn open(path: &Path, create: bool, key: &Key) -> std::io::Result<History> {
    History::open_with_key(path, create, |_, _| Ok(key.clone()))
}

fn keyed_connection(path: &Path, key: &Key) -> Connection {
    let database = Connection::open(path).unwrap();
    let mut text = Zeroizing::new(String::new());
    for byte in &**key {
        write!(*text, "{byte:02x}").unwrap();
    }
    database.pragma_update(None, "key", &*text).unwrap();
    database
}

#[test]
fn history_records_scan_create_and_verify_with_file_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let work = temp.path();
    fs::create_dir(work.join("fixture")).unwrap();
    fs::create_dir(work.join("settings")).unwrap();
    fs::write(
        work.join("settings/config.json"),
        br#"{"version":1,"profiles":{"default":{"folders":["../fixture"]}}}"#,
    )
    .unwrap();
    let config = ["--config", "settings/config.json"];
    fs::write(work.join("fixture/sample.txt"), b"synthetic old").unwrap();
    for command in [&["scan"][..], &["baseline", "create"]] {
        let mut args = command.to_vec();
        args.extend(config);
        let result = support::run(work, &args);
        assert!(result.status.success(), "{result:?}");
    }
    fs::write(work.join("fixture/sample.txt"), b"synthetic new").unwrap();
    let mut verify = vec!["baseline", "verify"];
    verify.extend(config);
    assert_eq!(support::run(work, &verify).status.code(), Some(5));

    let path = work.join("settings/integrityguard.db");
    let bytes = fs::read(&path).unwrap();
    assert!(!bytes.starts_with(b"SQLite format 3\0"));
    assert!(!bytes
        .windows(b"sample.txt".len())
        .any(|part| part == b"sample.txt"));
    let mut test_key = Zeroizing::new([0; 32]);
    std::io::Read::read_exact(
        &mut fs::File::open(work.join(".test-history-key")).unwrap(),
        &mut *test_key,
    )
    .unwrap();
    let history = open(&path, false, &test_key).unwrap().recent(20).unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history.first().unwrap().1.changes.modified, 1);
    let db = keyed_connection(&path, &test_key);
    let mut stmt = db
        .prepare("SELECT status, old_hash, new_hash, size FROM events ORDER BY id")
        .unwrap();
    let rows: Vec<(String, Option<String>, String, i64)> = stmt
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let [scanned, baselined, modified] = rows.as_slice() else {
        assert_eq!(rows.len(), 3);
        return;
    };
    assert_eq!(scanned.0, "SCANNED");
    assert_eq!(baselined.0, "BASELINED");
    assert_eq!(modified.0, "MODIFIED");
    assert_eq!(modified.1.as_ref(), Some(&baselined.2));
    assert_ne!(modified.2, baselined.2);
    assert_eq!(modified.3, 13);
}

#[test]
fn wrong_key_fails_and_does_not_change_database() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("history.db");
    let original_key = key();
    drop(open(&path, true, &original_key).unwrap());
    let before = fs::read(&path).unwrap();
    assert!(open(&path, true, &key()).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(
        open(&path, false, &original_key)
            .unwrap()
            .recent(1)
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn adds_watch_gaps_to_existing_v2_history_without_changing_rows() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("history.db");
    let key = key();
    let mut history = open(&path, true, &key).unwrap();
    history
        .record(
            &integrity_guard::storage::Scan::new("synthetic root".to_owned()),
            &[],
        )
        .unwrap();
    drop(history);
    let db = keyed_connection(&path, &key);
    db.execute("DROP TABLE watch_gaps", []).unwrap();
    drop(db);

    let history = open(&path, false, &key).unwrap();
    let (id, scan) = history.recent(1).unwrap().into_iter().next().unwrap();
    assert_eq!(scan.root, "synthetic root");
    assert!(history.gap_details(id).unwrap().is_none());
}

#[test]
fn unavailable_keyring_is_fatal_without_creating_a_database_or_baseline() {
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir(temp.path().join("fixture")).unwrap();
    let result = support::invoke(
        temp.path(),
        &["baseline", "create", "fixture", "-o", "baseline.json"],
        true,
    );
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("OS keyring is unavailable"));
    assert!(!temp.path().join("integrityguard.db").exists());
    assert!(!temp.path().join("baseline.json").exists());
}

#[test]
fn migrates_encrypted_v1_and_preserves_rows() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("history.db");
    let key = key();
    let db = keyed_connection(&path, &key);
    db.execute_batch("
        CREATE TABLE schema_version (version INTEGER NOT NULL);
        INSERT INTO schema_version VALUES (1);
        CREATE TABLE scans (
            id INTEGER PRIMARY KEY, started_utc TEXT, root TEXT, files INTEGER,
            errors INTEGER, skipped INTEGER, unchanged INTEGER, modified INTEGER,
            created INTEGER, deleted INTEGER
        );
        CREATE TABLE events (
            id INTEGER PRIMARY KEY, scan_id INTEGER REFERENCES scans(id),
            path TEXT, status TEXT, old_hash TEXT, new_hash TEXT
        );
        INSERT INTO scans VALUES (1, '2026-01-01T00:00:00.000000000Z', 'fixture', 1, 0, 0, 0, 0, 0, 0);
        INSERT INTO events VALUES (1, 1, 'sample.txt', 'SCANNED', NULL, 'example');
     ").unwrap();
    drop(db);
    let rows = open(&path, false, &key).unwrap().recent(1).unwrap();
    assert_eq!(rows.first().unwrap().1.root, "fixture");
    let db = keyed_connection(&path, &key);
    let version: i64 = db
        .query_row("SELECT version FROM schema_version", [], |row| row.get(0))
        .unwrap();
    let old_event: (String, Option<i64>) = db
        .query_row("SELECT path, size FROM events", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!(version, 2);
    assert_eq!(old_event, ("sample.txt".to_owned(), None));
}

#[test]
fn corrupt_and_plaintext_databases_are_fatal_and_preserved() {
    let temp = tempfile::tempdir().unwrap();
    let work = temp.path();
    let path = work.join("history.db");
    fs::write(&path, b"deliberately corrupt").unwrap();
    let result = support::run(work, &["history", "--db", "history.db"]);
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(fs::read(&path).unwrap(), b"deliberately corrupt");

    let plaintext = work.join("plain.db");
    let db = Connection::open(&plaintext).unwrap();
    db.execute_batch("CREATE TABLE test (value TEXT);").unwrap();
    drop(db);
    let original = fs::read(&plaintext).unwrap();
    assert!(open(&plaintext, true, &key()).is_err());
    assert_eq!(fs::read(&plaintext).unwrap(), original);
}

#[test]
fn cli_history_limit_and_database_override() {
    let temp = tempfile::tempdir().unwrap();
    let work = temp.path();
    for folder in ["first", "second", "third"] {
        fs::create_dir(work.join(folder)).unwrap();
        let run = support::run(work, &["scan", folder, "--db", "custom.db"]);
        assert!(run.status.success(), "{run:?}");
    }
    let result = support::run(work, &["history", "--db", "custom.db", "--limit", "2"]);
    assert!(result.status.success(), "{result:?}");
    let output = String::from_utf8(result.stdout).unwrap();
    let mut lines = output.lines();
    assert!(lines.next().unwrap().contains("third"));
    assert!(lines.next().unwrap().contains("second"));
    assert_eq!(lines.next(), None);
    assert!(!work.join("integrityguard.db").exists());
}
