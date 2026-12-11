//! Integration tests using only temporary synthetic directories.
#![allow(clippy::unwrap_used, reason = "Fixture setup and test assertions")]

use integrity_guard::config;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn fixture() -> (tempfile::TempDir, Value) {
    let dir = tempfile::tempdir().unwrap();
    for folder in ["first", "second"] {
        fs::create_dir(dir.path().join(folder)).unwrap();
    }
    let document = json!({
        "version": 1,
        "profiles": {
            "default": {"folders": ["first"]},
            "strict": {
                "folders": ["second"],
                "include_extensions": ["txt"],
                "exclude_patterns": ["*.tmp", "ignored*"],
                "max_file_size": 8
            }
        }
    });
    (dir, document)
}

fn set_default(document: &mut Value, field: &str, value: Value) {
    document
        .pointer_mut("/profiles/default")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert(field.to_owned(), value);
}

fn save(dir: &Path, document: &Value) {
    fs::write(dir.join("config.json"), document.to_string()).unwrap();
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_integrityguard"))
        .current_dir(dir)
        .args(args)
        .args(["--config", "config.json"])
        .output()
        .unwrap()
}

fn output(result: &Output, code: i32) -> String {
    assert_eq!(result.status.code(), Some(code), "{result:?}");
    String::from_utf8(result.stdout.clone()).unwrap()
}

#[test]
fn valid_config_resolves_relative_to_config_and_selects_profile() {
    let (dir, document) = fixture();
    save(dir.path(), &document);
    let cfg = config::load(&dir.path().join("config.json"), "default").unwrap();
    assert_eq!(
        cfg.folders,
        [dir.path().join("first").canonicalize().unwrap()]
    );
    fs::write(dir.path().join("second/strict.txt"), b"sample").unwrap();
    let result = run(dir.path(), &["scan", "--profile", "strict"]);
    assert!(output(&result, 0).contains("strict.txt"));
}

#[test]
fn invalid_json_is_fatal_without_echoing_content() {
    let (dir, _) = fixture();
    fs::write(dir.path().join("config.json"), b"{sensitive_sample").unwrap();
    let result = run(dir.path(), &["baseline", "create"]);
    output(&result, 1);
    assert!(!String::from_utf8_lossy(&result.stderr).contains("sensitive_sample"));
    assert!(!dir.path().join("baseline.json").exists());
}

#[test]
fn unknown_profile_is_fatal_for_every_command() {
    let (dir, document) = fixture();
    save(dir.path(), &document);
    for args in [
        &["scan", "--profile", "unknown"][..],
        &["baseline", "create", "--profile", "unknown"],
        &["baseline", "verify", "--profile", "unknown"],
    ] {
        let result = run(dir.path(), args);
        output(&result, 1);
        assert!(String::from_utf8_lossy(&result.stderr).contains("Unknown config profile"));
    }
}

#[test]
fn include_filter_counts_skipped_and_applies_to_both_snapshots() {
    let (dir, document) = fixture();
    save(dir.path(), &document);
    fs::write(dir.path().join("second/note.TXT"), b"sample").unwrap();
    fs::write(dir.path().join("second/sample.dat"), b"sample").unwrap();
    let scan = run(dir.path(), &["scan", "--profile", "strict"]);
    let text = output(&scan, 0);
    assert!(text.contains("note.TXT") && !text.contains("sample.dat"));
    assert!(String::from_utf8_lossy(&scan.stderr).contains("skipped=1"));
    output(
        &run(dir.path(), &["baseline", "create", "--profile", "strict"]),
        0,
    );
    fs::remove_file(dir.path().join("second/sample.dat")).unwrap();
    fs::write(dir.path().join("second/new.dat"), b"sample").unwrap();
    let verify = run(dir.path(), &["baseline", "verify", "--profile", "strict"]);
    assert!(output(&verify, 0).contains("UNCHANGED=1 MODIFIED=0 CREATED=0 DELETED=0"));
    assert!(String::from_utf8_lossy(&verify.stderr).contains("skipped=1"));
}

#[test]
fn exclude_glob_prunes_matching_directory_and_file() {
    let (dir, document) = fixture();
    save(dir.path(), &document);
    fs::create_dir(dir.path().join("second/ignored-dir")).unwrap();
    for file in ["ignored-dir/hidden.txt", "ignored-file.txt", "visible.txt"] {
        fs::write(dir.path().join("second").join(file), b"sample").unwrap();
    }
    let scan = run(dir.path(), &["scan", "--profile", "strict"]);
    let text = output(&scan, 0);
    assert!(
        text.contains("visible.txt")
            && !text.contains("hidden.txt")
            && !text.contains("ignored-file.txt")
    );
    assert!(String::from_utf8_lossy(&scan.stderr).contains("skipped=2"));
    output(
        &run(dir.path(), &["baseline", "create", "--profile", "strict"]),
        0,
    );
    fs::remove_file(dir.path().join("second/ignored-file.txt")).unwrap();
    fs::write(dir.path().join("second/ignored-new.txt"), b"another").unwrap();
    let verify = run(dir.path(), &["baseline", "verify", "--profile", "strict"]);
    assert!(output(&verify, 0).contains("UNCHANGED=1 MODIFIED=0 CREATED=0 DELETED=0"));
}

#[test]
fn multiple_folders_have_independent_records_in_one_baseline() {
    let (dir, mut document) = fixture();
    set_default(&mut document, "folders", json!(["second", "first"]));
    save(dir.path(), &document);
    for folder in ["first", "second"] {
        fs::write(dir.path().join(folder).join("same.txt"), b"sample").unwrap();
    }
    let scan = run(dir.path(), &["scan"]);
    assert_eq!(output(&scan, 0).matches("same.txt").count(), 2);
    output(&run(dir.path(), &["baseline", "create"]), 0);
    set_default(&mut document, "folders", json!(["first", "second"]));
    save(dir.path(), &document);
    fs::write(dir.path().join("second/same.txt"), b"change").unwrap();
    let text = output(&run(dir.path(), &["baseline", "verify"]), 5);
    assert!(text.contains("UNCHANGED=1 MODIFIED=0 CREATED=0 DELETED=0"));
    assert!(text.contains("UNCHANGED=0 MODIFIED=1 CREATED=0 DELETED=0"));
}

#[test]
fn baseline_inside_any_monitored_folder_is_fatal() {
    let (dir, mut document) = fixture();
    set_default(&mut document, "folders", json!(["first", "second"]));
    save(dir.path(), &document);
    let inside = "second/blocked.json";
    let create = run(dir.path(), &["baseline", "create", "-o", inside]);
    output(&create, 1);
    assert!(!dir.path().join(inside).exists());
    output(&run(dir.path(), &["baseline", "create"]), 0);
    fs::copy(dir.path().join("baseline.json"), dir.path().join(inside)).unwrap();
    let verify = run(dir.path(), &["baseline", "verify", "--baseline", inside]);
    output(&verify, 1);
    assert!(String::from_utf8_lossy(&verify.stderr).contains("outside the monitored root"));
}

#[test]
fn empty_folder_list_is_fatal() {
    let (dir, mut document) = fixture();
    set_default(&mut document, "folders", json!([]));
    save(dir.path(), &document);
    output(&run(dir.path(), &["scan"]), 1);
}

#[test]
fn missing_folder_duplicate_alias_and_invalid_glob_block_publication() {
    let (dir, mut document) = fixture();
    for invalid_folders in [json!(["first", "missing"]), json!(["first", "./first"])] {
        set_default(&mut document, "folders", invalid_folders);
        save(dir.path(), &document);
        output(&run(dir.path(), &["baseline", "create"]), 1);
        assert!(!dir.path().join("baseline.json").exists());
    }
    set_default(&mut document, "folders", json!(["first"]));
    set_default(&mut document, "exclude_patterns", json!(["["]));
    save(dir.path(), &document);
    let result = run(dir.path(), &["baseline", "create"]);
    output(&result, 1);
    assert!(String::from_utf8_lossy(&result.stderr).contains("Invalid exclude glob"));
    assert!(!dir.path().join("baseline.json").exists());
}

#[test]
fn size_limit_is_inclusive_and_crossings_do_not_emit_creation_or_deletion() {
    let (dir, document) = fixture();
    save(dir.path(), &document);
    fs::write(dir.path().join("second/grows.txt"), b"12345678").unwrap();
    fs::write(dir.path().join("second/shrinks.txt"), b"123456789").unwrap();
    let scan = run(dir.path(), &["scan", "--profile", "strict"]);
    let text = output(&scan, 0);
    assert!(text.contains("grows.txt") && !text.contains("shrinks.txt"));
    output(
        &run(dir.path(), &["baseline", "create", "--profile", "strict"]),
        0,
    );
    fs::write(dir.path().join("second/grows.txt"), b"123456789").unwrap();
    fs::write(dir.path().join("second/shrinks.txt"), b"12345678").unwrap();
    let verify = run(dir.path(), &["baseline", "verify", "--profile", "strict"]);
    assert!(output(&verify, 0).contains("UNCHANGED=0 MODIFIED=0 CREATED=0 DELETED=0"));
    assert!(String::from_utf8_lossy(&verify.stderr).contains("skipped=1"));
}

#[test]
fn changed_filter_settings_fail_before_comparison() {
    let (dir, mut document) = fixture();
    save(dir.path(), &document);
    output(&run(dir.path(), &["baseline", "create"]), 0);
    set_default(&mut document, "max_file_size", json!(10));
    save(dir.path(), &document);
    let result = run(dir.path(), &["baseline", "verify"]);
    assert_eq!(output(&result, 1), "");
    assert!(String::from_utf8_lossy(&result.stderr).contains("matching filter"));
}
