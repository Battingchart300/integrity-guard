#![allow(clippy::unwrap_used, reason = "test assertions")]

use integrity_guard::baseline::{self, Baseline};
use integrity_guard::compare::{compare, Counts, Status};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

fn snapshot(root: &Path) -> Baseline {
    let (baseline, summary) = baseline::capture(root, |_| Ok(())).unwrap();
    assert_eq!(summary.errors, 0);
    baseline
}

#[test]
fn mixed_changes_and_order() {
    let root = tempfile::tempdir().unwrap();
    for name in ["a", "b", "c"] {
        fs::write(root.path().join(name), b"abc").unwrap();
    }
    let old = snapshot(root.path());
    fs::write(root.path().join("b"), b"xyz").unwrap();
    fs::remove_file(root.path().join("c")).unwrap();
    fs::write(root.path().join("d"), b"abc").unwrap();
    let current = snapshot(root.path());
    let mut events = Vec::new();
    let counts = compare(&old, &current, |path, status| {
        events.push((path.to_path_buf(), status));
        Ok(())
    })
    .unwrap();
    assert_eq!(
        counts,
        Counts {
            unchanged: 1,
            modified: 1,
            created: 1,
            deleted: 1
        }
    );
    assert!(counts.has_changes());
    assert_eq!(
        events,
        vec![
            (PathBuf::from("a"), Status::Unchanged),
            (PathBuf::from("b"), Status::Modified),
            (PathBuf::from("c"), Status::Deleted),
            (PathBuf::from("d"), Status::Created)
        ]
    );
}

#[test]
fn mtime_only_is_unchanged_but_size_alone_is_modified() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("a"), b"abc").unwrap();
    let old = snapshot(root.path());
    let mut current = snapshot(root.path());
    let entry = current.files.first_mut().unwrap();
    entry.mtime.seconds = entry.mtime.seconds.checked_add(1).unwrap();
    let counts = compare(&old, &current, |_, status| {
        assert_eq!(status, Status::Unchanged);
        Ok(())
    })
    .unwrap();
    assert!(!counts.has_changes());
    current.files.first_mut().unwrap().size = 4;
    let counts = compare(&old, &current, |_, status| {
        assert_eq!(status, Status::Modified);
        Ok(())
    })
    .unwrap();
    assert_eq!(counts.modified, 1);
}

#[test]
fn invalid_paths_and_hashes_are_rejected() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("a"), b"abc").unwrap();
    let mut baseline = snapshot(root.path());
    baseline.files.first_mut().unwrap().path = PathBuf::from("../outside");
    assert_eq!(
        baseline::validate(&baseline).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let entry = baseline.files.first_mut().unwrap();
    entry.path = PathBuf::from("a");
    entry.sha256 = "invalid".to_owned();
    assert_eq!(
        baseline::validate(&baseline).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn output_error_propagates() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("a"), b"abc").unwrap();
    let baseline = snapshot(root.path());
    let result = compare(&baseline, &baseline, |_, _| {
        Err(io::Error::from(io::ErrorKind::BrokenPipe))
    });
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
}
