#![allow(clippy::unwrap_used, reason = "test assertions")]

use std::fs;
use std::process::Command;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_integrityguard"))
}

#[test]
fn help_and_version_are_available() {
    let help = cli().arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8(help.stdout).unwrap().contains("scan"));
    let output = cli().arg("--version").output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(env!("CARGO_PKG_VERSION")));
    assert!(text.contains("PTS6845"));
    assert!(text.contains("https://battingchart300.github.io"));
}

#[test]
fn scan_outputs_hash_not_contents_and_creates_log_outside_root() {
    let work = tempfile::tempdir().unwrap();
    let folder = work.path().join("fixture");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("test.txt"), b"abc").unwrap();
    fs::write(folder.join("private.txt"), b"SYNTHETIC_SECRET_MARKER").unwrap();
    let output = cli()
        .current_dir(work.path())
        .arg("scan")
        .arg(&folder)
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    assert!(!text.contains("SYNTHETIC_SECRET_MARKER"));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("Scan finished"));
    let logs: Vec<_> = fs::read_dir(work.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "log"))
        .collect();
    assert_eq!(logs.len(), 1);
    let log = fs::read_to_string(logs.first().unwrap()).unwrap();
    assert!(log.contains("files=2 errors=0 skipped=0"));
    assert!(!log.contains("SYNTHETIC_SECRET_MARKER"));
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 2);
}

#[test]
fn missing_root_and_invalid_arguments_have_distinct_exit_codes() {
    let work = tempfile::tempdir().unwrap();
    let missing = cli()
        .current_dir(work.path())
        .args(["scan", "missing"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8(missing.stderr)
        .unwrap()
        .contains("Scan failed"));
    let bad = cli().arg("scan").output().unwrap();
    assert_eq!(bad.status.code(), Some(2));
}
