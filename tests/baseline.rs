#![allow(clippy::unwrap_used, reason = "test assertions")]

use integrity_guard::baseline;
use integrity_guard::scanner;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn invoke(work: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_integrityguard"))
        .current_dir(work)
        .args(args)
        .output()
        .unwrap()
}

fn fixture() -> tempfile::TempDir {
    let work = tempfile::tempdir().unwrap();
    fs::create_dir(work.path().join("fixture")).unwrap();
    work
}

fn create(work: &Path) -> Output {
    invoke(
        work,
        &["baseline", "create", "fixture", "-o", "baseline.json"],
    )
}

fn verify(work: &Path) -> Output {
    invoke(
        work,
        &[
            "baseline",
            "verify",
            "fixture",
            "--baseline",
            "baseline.json",
        ],
    )
}

#[test]
fn unchanged_and_metadata_only_json() {
    let work = fixture();
    fs::write(work.path().join("fixture/a"), b"SYNTHETIC_SECRET_MARKER").unwrap();
    assert_eq!(create(work.path()).status.code(), Some(0));
    let raw = fs::read_to_string(work.path().join("baseline.json")).unwrap();
    assert!(!raw.contains("SYNTHETIC_SECRET_MARKER"));
    let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let object = json.as_object().unwrap();
    assert_eq!(object.len(), 4);
    assert_eq!(object.get("version").unwrap().as_u64(), Some(1));
    let file = object
        .get("files")
        .unwrap()
        .as_array()
        .unwrap()
        .first()
        .unwrap();
    let keys = file.as_object().unwrap();
    assert_eq!(keys.len(), 4);
    for key in ["path", "size", "mtime", "sha256"] {
        assert!(keys.contains_key(key));
    }
    let result = verify(work.path());
    assert_eq!(result.status.code(), Some(0));
    assert!(String::from_utf8(result.stdout)
        .unwrap()
        .contains("UNCHANGED=1 MODIFIED=0 CREATED=0 DELETED=0"));
    assert_eq!(
        fs::read_to_string(work.path().join("baseline.json")).unwrap(),
        raw
    );
    for entry in fs::read_dir(work.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "log") {
            assert!(!fs::read_to_string(path)
                .unwrap()
                .contains("SYNTHETIC_SECRET_MARKER"));
        }
    }
    assert_eq!(
        fs::read_dir(work.path().join("fixture")).unwrap().count(),
        1
    );
}

#[test]
fn modified_content_same_size() {
    let work = fixture();
    let file = work.path().join("fixture/a");
    fs::write(&file, b"abc").unwrap();
    assert!(create(work.path()).status.success());
    fs::write(file, b"xyz").unwrap();
    let result = verify(work.path());
    assert_eq!(result.status.code(), Some(5));
    assert!(String::from_utf8(result.stdout)
        .unwrap()
        .contains("UNCHANGED=0 MODIFIED=1 CREATED=0 DELETED=0"));
}

#[test]
fn created_file() {
    let work = fixture();
    assert!(create(work.path()).status.success());
    fs::write(work.path().join("fixture/a"), b"fixture").unwrap();
    let result = verify(work.path());
    assert_eq!(result.status.code(), Some(5));
    assert!(String::from_utf8(result.stdout)
        .unwrap()
        .contains("UNCHANGED=0 MODIFIED=0 CREATED=1 DELETED=0"));
}

#[test]
fn deleted_file() {
    let work = fixture();
    let file = work.path().join("fixture/a");
    fs::write(&file, b"fixture").unwrap();
    assert!(create(work.path()).status.success());
    fs::remove_file(file).unwrap();
    let result = verify(work.path());
    assert_eq!(result.status.code(), Some(5));
    assert!(String::from_utf8(result.stdout)
        .unwrap()
        .contains("UNCHANGED=0 MODIFIED=0 CREATED=0 DELETED=1"));
}

#[test]
fn empty_folder() {
    let work = fixture();
    assert!(create(work.path()).status.success());
    let result = verify(work.path());
    assert_eq!(result.status.code(), Some(0));
    assert!(String::from_utf8(result.stdout)
        .unwrap()
        .contains("UNCHANGED=0 MODIFIED=0 CREATED=0 DELETED=0"));
}

#[test]
fn corrupted_baseline_is_fatal_without_echoing_content() {
    let work = fixture();
    fs::write(
        work.path().join("baseline.json"),
        b"{SYNTHETIC_SECRET_MARKER",
    )
    .unwrap();
    let result = verify(work.path());
    assert_eq!(result.status.code(), Some(1));
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(stderr.contains("Invalid baseline JSON"));
    assert!(!stderr.contains("SYNTHETIC_SECRET_MARKER"));
    assert_eq!(result.stdout.as_slice(), b"");
}

#[test]
fn rename_is_created_and_deleted() {
    let work = fixture();
    fs::write(work.path().join("fixture/a"), b"fixture").unwrap();
    assert!(create(work.path()).status.success());
    fs::rename(work.path().join("fixture/a"), work.path().join("fixture/b")).unwrap();
    let result = verify(work.path());
    assert_eq!(result.status.code(), Some(5));
    assert!(String::from_utf8(result.stdout)
        .unwrap()
        .contains("UNCHANGED=0 MODIFIED=0 CREATED=1 DELETED=1"));
}

#[test]
fn baseline_inside_root_is_rejected_and_existing_baseline_is_preserved() {
    let work = fixture();
    let result = invoke(
        work.path(),
        &[
            "baseline",
            "create",
            "fixture",
            "-o",
            "fixture/baseline.json",
        ],
    );
    assert_eq!(result.status.code(), Some(1));
    assert!(!work.path().join("fixture/baseline.json").exists());
    assert!(create(work.path()).status.success());
    let path = work.path().join("baseline.json");
    let original = fs::read(&path).unwrap();
    assert_eq!(create(work.path()).status.code(), Some(1));
    assert_eq!(fs::read(path).unwrap(), original);
}

#[test]
fn wrong_root_and_duplicate_records_are_rejected() {
    let work = fixture();
    fs::write(work.path().join("fixture/a"), b"fixture").unwrap();
    assert!(create(work.path()).status.success());
    fs::create_dir(work.path().join("other")).unwrap();
    let result = invoke(
        work.path(),
        &["baseline", "verify", "other", "--baseline", "baseline.json"],
    );
    assert_eq!(result.status.code(), Some(1));
    let root = scanner::validate_root(&work.path().join("fixture")).unwrap();
    let path = work.path().join("baseline.json");
    let mut data = baseline::read(&root, &path).unwrap();
    data.files.push(data.files.first().unwrap().clone());
    fs::write(&path, serde_json::to_vec(&data).unwrap()).unwrap();
    assert_eq!(verify(work.path()).status.code(), Some(1));
}

#[cfg(unix)]
#[test]
fn partial_scan_never_publishes_or_claims_deletion() {
    use std::os::unix::fs::PermissionsExt;
    let work = fixture();
    let blocked = work.path().join("fixture/blocked");
    fs::write(&blocked, b"fixture").unwrap();
    assert!(create(work.path()).status.success());
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&blocked).is_ok() {
        eprintln!("Permission test not applicable to privileged runner");
    } else {
        let result = verify(work.path());
        assert_eq!(result.status.code(), Some(3));
        assert_eq!(result.stdout.as_slice(), b"");
        let result = invoke(
            work.path(),
            &["baseline", "create", "fixture", "-o", "partial.json"],
        );
        assert_eq!(result.status.code(), Some(3));
        assert!(!work.path().join("partial.json").exists());
    }
    fs::set_permissions(blocked, fs::Permissions::from_mode(0o600)).unwrap();
}
