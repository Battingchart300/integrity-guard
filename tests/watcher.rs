#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "Integration fixture setup and assertions"
)]

mod support;

use integrity_guard::{config, storage::History, watcher};
use rusqlite::Connection;
use std::{
    fmt::Write as _,
    fs, io,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const KEY: [u8; 32] = [38; 32];
const TIMEOUT: Duration = Duration::from_secs(15);

struct Fixture {
    work: tempfile::TempDir,
    folder: PathBuf,
    config: PathBuf,
}

impl Fixture {
    fn new(settings: &str) -> Self {
        let work = tempfile::tempdir().unwrap();
        let folder = work.path().join("fixture");
        let config = work.path().join("config.json");
        fs::create_dir(&folder).unwrap();
        fs::write(
            &config,
            format!(
                r#"{{"version":1,"profiles":{{"default":{{"folders":["fixture"]{settings}}}}}}}"#
            ),
        )
        .unwrap();
        Self {
            work,
            folder,
            config,
        }
    }

    fn database(&self) -> PathBuf {
        self.work.path().join("integrityguard.db")
    }

    fn open(&self) -> History {
        History::open_with_key(&self.database(), true, |_, _| Ok(Zeroizing::new(KEY))).unwrap()
    }

    fn start(&self) -> Running {
        let config = config::load(&self.config, "default").unwrap();
        let mut history = self.open();
        let (tx, messages) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            watcher::run(&config, &mut history, &signal, |_, line| {
                tx.send(line.to_owned()).map_err(io::Error::other)
            })
        });
        let running = Running {
            stop,
            messages,
            handle,
        };
        running.wait_for("Watch ready");
        running
    }

    fn statuses(&self, key: &[u8; 32]) -> Vec<String> {
        let db = Connection::open(self.database()).unwrap();
        let mut password = Zeroizing::new(String::new());
        for byte in key {
            write!(*password, "{byte:02x}").unwrap();
        }
        db.pragma_update(None, "key", &*password).unwrap();
        let mut stmt = db.prepare("SELECT status FROM events ORDER BY id").unwrap();
        stmt.query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }
}

struct Running {
    stop: Arc<AtomicBool>,
    messages: Receiver<String>,
    handle: JoinHandle<io::Result<()>>,
}

impl Running {
    fn wait_for(&self, expected: &str) -> String {
        let start = Instant::now();
        loop {
            let message = self
                .messages
                .recv_timeout(TIMEOUT.saturating_sub(start.elapsed()))
                .unwrap_or_else(|error| panic!("Waiting for {expected:?}: {error}"));
            if message.starts_with(expected) {
                return message;
            }
        }
    }

    fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        self.wait_for("WATCH_STOPPED");
        self.handle.join().unwrap().unwrap();
    }
}

#[test]
fn native_events_create_modify_delete_and_rename() {
    let fixture = Fixture::new(r#", "watch":{"interval_seconds":0,"debounce_ms":100}"#);
    let running = fixture.start();
    let file = fixture.folder.join("first.txt");
    fs::write(&file, "synthetic original").unwrap();
    assert!(running.wait_for("CREATED").contains("first.txt"));
    fs::write(&file, "synthetic changed").unwrap();
    assert!(running.wait_for("MODIFIED").contains("first.txt"));

    let destination = fixture.folder.join("second.txt");
    fs::rename(&file, &destination).unwrap();
    let mut rename = Vec::new();
    for _ in 0..2 {
        rename.push(running.messages.recv_timeout(TIMEOUT).unwrap());
    }
    assert!(rename
        .iter()
        .any(|line| line.starts_with("DELETED") && line.contains("first.txt")));
    assert!(rename
        .iter()
        .any(|line| line.starts_with("CREATED") && line.contains("second.txt")));
    fs::remove_file(destination).unwrap();
    assert!(running.wait_for("DELETED").contains("second.txt"));
    running.stop();
    assert_eq!(
        fixture.statuses(&KEY),
        [
            "WATCH_INITIAL_SCAN",
            "CREATED",
            "MODIFIED",
            "DELETED",
            "CREATED",
            "DELETED",
            "WATCH_STOPPED",
        ]
    );
}

#[test]
fn default_debounce_coalesces_rapid_writes_and_ignores_unchanged_hash() {
    let fixture = Fixture::new(r#", "watch":{"interval_seconds":0}"#);
    let file = fixture.folder.join("existing.txt");
    fs::write(&file, "synthetic baseline").unwrap();
    let running = fixture.start();
    for value in ["save 1", "save 2", "save 3"] {
        fs::write(&file, value).unwrap();
        thread::sleep(Duration::from_millis(120));
    }
    running.wait_for("MODIFIED");
    fs::write(&file, "save 3").unwrap();
    thread::sleep(Duration::from_millis(120));
    running.stop();
    assert_eq!(
        fixture.statuses(&KEY),
        ["WATCH_INITIAL_SCAN", "MODIFIED", "WATCH_STOPPED"]
    );
}

#[test]
fn scheduler_records_periodic_full_scan_with_legacy_config_defaults() {
    let fixture = Fixture::new("");
    let mut config = config::load(&fixture.config, "default").unwrap();
    assert_eq!(config.watch.interval_seconds, 300);
    assert_eq!(config.watch.debounce_ms, 1_000);
    fs::write(fixture.folder.join("scan-me.txt"), "synthetic scan").unwrap();
    config.watch.interval_seconds = 1;
    let mut history = fixture.open();
    let stop = AtomicBool::new(false);
    watcher::run(&config, &mut history, &stop, |_, line| {
        if line.starts_with("WATCH_PERIODIC_SCAN ") {
            stop.store(true, Ordering::Relaxed);
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(
        fixture.statuses(&KEY),
        ["WATCH_INITIAL_SCAN", "WATCH_PERIODIC_SCAN", "WATCH_STOPPED"]
    );
    let scans = history.recent(3).unwrap();
    let [(_, _), (_, periodic), (_, initial)] = scans.as_slice() else {
        panic!("Expected initial, periodic and shutdown records");
    };
    assert_eq!(initial.summary.files, 1);
    assert_eq!(periodic.summary.files, 1);
}

#[test]
fn lost_root_logs_and_persists_a_timed_gap() {
    let fixture = Fixture::new(r#", "watch":{"interval_seconds":0}"#);
    let running = fixture.start();
    fs::rename(&fixture.folder, fixture.work.path().join("moved-away")).unwrap();
    let gap = running.wait_for("MONITORING_GAP");
    assert!(gap.contains("start=") && gap.contains("end="));
    assert!(running.handle.join().unwrap().is_err());
    let history = fixture.open();
    let (id, scan) = history.recent(1).unwrap().into_iter().next().unwrap();
    let (end, reason) = history.gap_details(id).unwrap().unwrap();
    assert!(
        chrono::DateTime::parse_from_rfc3339(&end).unwrap()
            >= chrono::DateTime::parse_from_rfc3339(&scan.started_utc).unwrap()
    );
    assert_ne!(reason, "");
    assert_eq!(
        fixture.statuses(&KEY),
        ["WATCH_INITIAL_SCAN", "MONITORING_GAP"]
    );
}

#[test]
fn keyring_unavailable_exits_one_before_watcher_and_database() {
    let fixture = Fixture::new("");
    let output = support::invoke(
        fixture.work.path(),
        &["watch", "--config", "config.json"],
        true,
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("OS keyring is unavailable"));
    assert!(!stderr.contains("Watch ready"));
    assert!(!fixture.database().exists());
    let help = support::run(fixture.work.path(), &["watch", "--help"]);
    assert!(help.status.success());
    assert!(fs::read_dir(fixture.work.path())
        .unwrap()
        .filter_map(Result::ok)
        .all(|entry| { !entry.file_name().to_string_lossy().ends_with(".log") }));
}

#[cfg(unix)]
fn signal_shutdown(fixture: &Fixture, signal: &str) {
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
    };

    let mut child = support::command(
        fixture.work.path(),
        &["watch", "--config", "config.json", "--interval", "0"],
        false,
    )
    .stdout(Stdio::null())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    let stderr = child.stderr.take().unwrap();
    let (send, receive) = mpsc::channel();
    let reader = thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            if send.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    let ready = Instant::now();
    loop {
        match receive.recv_timeout(TIMEOUT.saturating_sub(ready.elapsed())) {
            Ok(line) if line.contains("Watch ready") => break,
            Ok(_) => {}
            Err(error) => {
                drop(child.kill());
                drop(child.wait());
                panic!("CLI watch did not start: {error}");
            }
        }
    }
    // CLI --interval 0 overrides the configured one-second scan.
    thread::sleep(Duration::from_millis(1_250));
    fs::write(fixture.folder.join("pending.txt"), "synthetic shutdown").unwrap();
    thread::sleep(Duration::from_millis(150));
    assert!(Command::new("kill")
        .args([signal, &child.id().to_string()])
        .status()
        .unwrap()
        .success());
    let waiting = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if waiting.elapsed() >= TIMEOUT {
            drop(child.kill());
            drop(child.wait());
            panic!("CLI watch did not stop");
        }
        thread::sleep(Duration::from_millis(20));
    };
    reader.join().unwrap();
    assert_eq!(status.code(), Some(0));
    assert!(receive
        .try_iter()
        .any(|line| line.contains("WATCH_STOPPED")));
    let key: [u8; 32] = fs::read(fixture.work.path().join(".test-history-key"))
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        fixture.statuses(&key),
        ["WATCH_INITIAL_SCAN", "CREATED", "WATCH_STOPPED"]
    );
}

#[cfg(unix)]
#[test]
fn ctrl_c_and_sigterm_commit_pending_changes_and_exit_zero() {
    for signal in ["-INT", "-TERM"] {
        let fixture = Fixture::new(r#", "watch":{"interval_seconds":1,"debounce_ms":60000}"#);
        signal_shutdown(&fixture, signal);
    }
}

#[test]
fn respects_extensions_and_excluded_directories() {
    let fixture = Fixture::new(
        r#", "include_extensions":["txt"], "exclude_patterns":["skip"], "watch":{"interval_seconds":0}"#,
    );
    let running = fixture.start();
    let outside_scope = fixture.folder.join("skip");
    fs::create_dir(&outside_scope).unwrap();
    fs::write(outside_scope.join("filtered.txt"), "synthetic ignored").unwrap();
    fs::write(fixture.folder.join("filtered.bin"), "synthetic ignored").unwrap();
    fs::write(fixture.folder.join("included.txt"), "synthetic included").unwrap();
    assert!(running.wait_for("CREATED").contains("included.txt"));
    running.stop();
    assert_eq!(
        fixture.statuses(&KEY),
        ["WATCH_INITIAL_SCAN", "CREATED", "WATCH_STOPPED"]
    );
}
