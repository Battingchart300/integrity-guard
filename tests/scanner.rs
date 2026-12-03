#![allow(clippy::unwrap_used, reason = "test assertions")]

use integrity_guard::scanner::{scan, validate_root, FileRecord, Notice, ScanSummary};
use std::fs;
use std::io;
use std::path::Path;

fn collect(root: &Path) -> (ScanSummary, Vec<FileRecord>, Vec<Notice>) {
    let mut records = Vec::new();
    let mut notices = Vec::new();
    let summary = scan(
        root,
        |record| {
            records.push(record);
            Ok(())
        },
        |notice| {
            notices.push(notice);
            Ok(())
        },
    )
    .unwrap();
    (summary, records, notices)
}

#[test]
fn nested_files_have_exact_records_and_no_modification() {
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("nested");
    fs::create_dir(&nested).unwrap();
    let path = nested.join("abc.txt");
    fs::write(&path, b"abc").unwrap();
    fs::write(dir.path().join("empty.txt"), b"").unwrap();
    let before = fs::metadata(&path).unwrap().modified().unwrap();
    let (summary, records, notices) = collect(dir.path());
    assert_eq!(
        summary,
        ScanSummary {
            files: 2,
            errors: 0,
            skipped: 0
        }
    );
    assert!(matches!(notices.as_slice(), []), "{notices:?}");
    let record = records
        .iter()
        .find(|r| r.path.ends_with("abc.txt"))
        .unwrap();
    assert_eq!(record.size, 3);
    assert_eq!(record.mtime, before);
    assert_eq!(
        record.sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(fs::read(&path).unwrap(), b"abc");
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), before);
}

#[test]
fn empty_folder_is_valid() {
    let dir = tempfile::tempdir().unwrap();
    let (summary, records, notices) = collect(dir.path());
    assert_eq!(summary, ScanSummary::default());
    assert!(records.is_empty() && notices.is_empty());
}

#[test]
fn invalid_roots_have_specific_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("not-a-folder");
    assert_eq!(
        validate_root(&path).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    fs::write(&path, b"fixture").unwrap();
    assert_eq!(
        validate_root(&path).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn failed_output_is_not_reported_as_success() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("file"), b"fixture").unwrap();
    let error = scan(
        dir.path(),
        |_| Err(io::Error::from(io::ErrorKind::BrokenPipe)),
        |_| Ok(()),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
}

#[cfg(unix)]
#[test]
fn links_outside_root_are_not_followed() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("outside.txt"), b"fixture").unwrap();
    symlink(outside.path(), dir.path().join("outside-link")).unwrap();
    let (summary, records, notices) = collect(dir.path());
    assert_eq!(
        summary,
        ScanSummary {
            files: 0,
            errors: 0,
            skipped: 1
        }
    );
    assert_eq!(records, []);
    assert!(matches!(notices.as_slice(), [Notice::Skipped { .. }]));
    assert_eq!(
        validate_root(&dir.path().join("outside-link"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[cfg(unix)]
#[test]
fn notice_sink_failure_is_propagated() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    symlink(dir.path(), dir.path().join("link")).unwrap();
    let error = scan(
        dir.path(),
        |_| Ok(()),
        |_| Err(io::Error::from(io::ErrorKind::BrokenPipe)),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
}

#[cfg(unix)]
#[test]
fn unreadable_file_is_partial_and_other_file_is_processed() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let blocked = dir.path().join("blocked");
    fs::write(&blocked, b"fixture").unwrap();
    fs::write(dir.path().join("readable"), b"fixture").unwrap();
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
    // Root or a privileged runner may still read mode-000 files.
    match fs::File::open(&blocked) {
        Ok(_) => eprintln!("Permission test not applicable to privileged runner"),
        Err(error) => {
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            let (summary, records, notices) = collect(dir.path());
            assert_eq!(
                summary,
                ScanSummary {
                    files: 1,
                    errors: 1,
                    skipped: 0
                }
            );
            assert!(records.iter().any(|r| r.path.ends_with("readable")));
            assert!(
                matches!(notices.as_slice(), [Notice::Error { error, .. }] if error.kind() == io::ErrorKind::PermissionDenied)
            );
        }
    }
}
