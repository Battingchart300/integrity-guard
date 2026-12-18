//! Child process adapter for the production CLI with a per-fixture temporary key.
#![allow(clippy::unwrap_used, reason = "Integration test process setup")]

use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command, Output};

const MARKER: &[u8] = b"\x1eINTEGRITYGUARD-TEST-STDOUT\x1e";

mod app {
    include!("../../src/app.rs");

    #[test]
    #[ignore = "Invoked in a child process by CLI integration tests"]
    fn run_child() {
        let Some(count) = env::var_os("IG_TEST_ARG_COUNT") else {
            return;
        };
        let count: usize = count.into_string().unwrap().parse().unwrap();
        let args = std::iter::once(OsString::from("integrityguard"))
            .chain((0..count).map(|index| env::var_os(format!("IG_TEST_ARG_{index}")).unwrap()));
        io::stdout().lock().write_all(super::MARKER).unwrap();
        std::process::exit(i32::from(run_cli(args, super::open_test_history)));
    }
}

fn open_test_history(
    path: &Path,
    create: bool,
) -> std::io::Result<integrity_guard::storage::History> {
    integrity_guard::storage::History::open_with_key(path, create, |_, _| {
        if std::env::var_os("IG_TEST_KEYRING_UNAVAILABLE").is_some() {
            return Err(std::io::Error::other("OS keyring is unavailable"));
        }
        let path = std::env::current_dir()?.join(".test-history-key");
        let mut bytes = zeroize::Zeroizing::new([0; 32]);
        let mut input = std::fs::File::open(path)?;
        std::io::Read::read_exact(&mut input, &mut *bytes)?;
        Ok(bytes)
    })
}

pub fn run(dir: &Path, args: &[impl AsRef<OsStr>]) -> Output {
    invoke(dir, args, false)
}

pub fn command(dir: &Path, args: &[impl AsRef<OsStr>], unavailable: bool) -> Command {
    let key_path = dir.join(".test-history-key");
    if !key_path.exists() {
        let mut key = zeroize::Zeroizing::new([0; 32]);
        getrandom::fill(&mut *key).unwrap();
        std::fs::write(key_path, key.as_slice()).unwrap();
    }
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .current_dir(dir)
        .args([
            "--exact",
            "support::app::run_child",
            "--nocapture",
            "--ignored",
        ])
        .env("IG_TEST_ARG_COUNT", args.len().to_string());
    if unavailable {
        child.env("IG_TEST_KEYRING_UNAVAILABLE", "1");
    }
    for (index, arg) in args.iter().enumerate() {
        child.env(format!("IG_TEST_ARG_{index}"), arg.as_ref());
    }
    child
}

pub fn invoke(dir: &Path, args: &[impl AsRef<OsStr>], unavailable: bool) -> Output {
    let mut output = command(dir, args, unavailable).output().unwrap();
    let marker = output
        .stdout
        .windows(MARKER.len())
        .position(|window| window == MARKER);
    let prefix = marker
        .and_then(|index| index.checked_add(MARKER.len()))
        .unwrap();
    output.stdout.drain(..prefix);
    output
}
