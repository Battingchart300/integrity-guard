use clap::Parser;
use integrity_guard::baseline;
use integrity_guard::cli::{BaselineCommand, Cli, Command, Target};
use integrity_guard::compare;
use integrity_guard::config::{self, Config, ConfiguredBaseline, Filters, RootSnapshot};
use integrity_guard::scanner::{self, Notice, ScanSummary};
use integrity_guard::storage::{self, Event, History, Scan};
use log::Level;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use std::{env, ffi::OsString};

// Keep paths quoted and escape control characters in line-oriented output.
struct EscapedPath<'a>(&'a Path);

impl fmt::Display for EscapedPath<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.0, formatter)
    }
}

// A synchronous, fallible sink. The log crate supplies the severity type;
// direct writes keep console/file I/O failures visible to the caller.
struct ScanLog {
    file: File,
}

impl ScanLog {
    fn open(roots: &[PathBuf]) -> io::Result<Self> {
        let cwd = fs::canonicalize(env::current_dir()?)?;
        let is_monitored = |path: &Path| roots.iter().any(|root| path.starts_with(root));
        let directory = if is_monitored(&cwd) {
            fs::canonicalize(env::temp_dir())?
        } else {
            cwd
        };
        if is_monitored(&directory) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "No log directory outside the monitored root",
            ));
        }
        let temp = tempfile::Builder::new()
            .prefix("integrityguard-")
            .suffix(".log")
            .tempfile_in(directory)?;
        let (file, path) = temp.keep().map_err(io::Error::other)?;
        let mut logger = Self { file };
        logger.write(Level::Info, &format!("Log file: {}", EscapedPath(&path)))?;
        Ok(logger)
    }

    fn write(&mut self, level: Level, message: &str) -> io::Result<()> {
        let timestamp = SystemTime::now();
        let line = format!("{timestamp:?} {level} {message}\n");
        self.file.write_all(line.as_bytes())?;
        self.file.flush()?;
        let mut stderr = io::stderr().lock();
        stderr.write_all(line.as_bytes())?;
        stderr.flush()
    }

    fn notice(&mut self, notice: &Notice) -> io::Result<()> {
        match notice {
            Notice::Error { path, error } => {
                let label = if error.kind() == io::ErrorKind::PermissionDenied {
                    "Access denied"
                } else {
                    "Scan error"
                };
                self.write(
                    Level::Warn,
                    &format!("{label}: {}: {error:?}", EscapedPath(path)),
                )
            }
            Notice::Skipped { path, reason } => self.write(
                Level::Info,
                &format!("Skipped {}: {reason}", EscapedPath(path)),
            ),
        }
    }
}

fn run_scan(target: &Target, open: OpenHistory) -> io::Result<u8> {
    let (roots, filters) = if let Some(config) = load_target_config(target)? {
        (config.folders, Some(config.filters))
    } else {
        (vec![scanner::validate_root(legacy_folder(target)?)?], None)
    };
    let mut logger = ScanLog::open(&roots)?;
    let mut history = RunHistory::open(target, &roots, None, open)?;
    let result = (|| {
        for root in roots {
            let summary = scan_root(&root, filters.as_ref(), &mut logger, &mut history.events)?;
            history.add_summary(&summary)?;
        }
        Ok(if history.scan.summary.errors == 0 {
            0
        } else {
            3
        })
    })();
    history.finish(result)
}

fn scan_root(
    root: &Path,
    filters: Option<&Filters>,
    logger: &mut ScanLog,
    events: &mut Vec<Event>,
) -> io::Result<ScanSummary> {
    logger.write(Level::Info, &format!("Scan started: {}", EscapedPath(root)))?;
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let result = scanner::scan_filtered(
        root,
        filters,
        |file| {
            writeln!(
                out,
                "path={}\tsize={}\tmtime={:?}\tsha256={}",
                EscapedPath(&file.path),
                file.size,
                file.mtime,
                file.sha256
            )?;
            out.flush()?;
            events.push(Event {
                path: file.path.to_string_lossy().into_owned(),
                status: "SCANNED",
                old_hash: None,
                new_hash: Some(file.sha256),
                size: Some(file.size),
            });
            Ok(())
        },
        |notice| logger.notice(&notice),
    );
    match result {
        Ok(summary) => {
            logger.write(
                Level::Info,
                &format!(
                    "Scan finished: files={} errors={} skipped={}",
                    summary.files, summary.errors, summary.skipped
                ),
            )?;
            Ok(summary)
        }
        Err(error) => {
            logger.write(Level::Error, &format!("Scan aborted: {error:?}"))?;
            Err(error)
        }
    }
}

// Baseline operations distinguish log failures from ordinary fatal errors.
// The v0.1 scan path and its existing exit semantics remain unchanged.
enum BaselineFailure {
    Fatal(io::Error),
    Log(io::Error),
}

impl From<io::Error> for BaselineFailure {
    fn from(error: io::Error) -> Self {
        Self::Fatal(error)
    }
}

fn capture_logged(
    root: &Path,
    logger: &mut ScanLog,
) -> Result<(baseline::Baseline, scanner::ScanSummary), BaselineFailure> {
    let mut log_failed = false;
    let result = baseline::capture(root, |notice| {
        logger.notice(&notice).inspect_err(|_| log_failed = true)
    });
    match result {
        Ok(snapshot) => Ok(snapshot),
        Err(error) if log_failed => Err(BaselineFailure::Log(error)),
        Err(error) => Err(BaselineFailure::Fatal(error)),
    }
}

fn baseline_operation(
    path: &Path,
    old: Option<baseline::Baseline>,
    root: &Path,
    logger: &mut ScanLog,
    history: &mut RunHistory,
) -> Result<u8, BaselineFailure> {
    let (current, summary) = capture_logged(root, logger)?;
    history.add_summary(&summary)?;
    logger
        .write(
            Level::Info,
            &format!(
                "Baseline scan: files={} errors={} skipped={}",
                summary.files, summary.errors, summary.skipped
            ),
        )
        .map_err(BaselineFailure::Log)?;
    if summary.errors != 0 {
        logger
            .write(
                Level::Warn,
                "Partial scan: no baseline written or comparison made",
            )
            .map_err(BaselineFailure::Log)?;
        return Ok(3);
    }
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    if let Some(old) = old {
        let counts = compare::compare_records(&old, &current, |change| {
            writeln!(
                out,
                "{}\tpath={}",
                change.status.label(),
                EscapedPath(change.path)
            )?;
            history.add_change(root, &change);
            Ok(())
        })?;
        history.add_counts(&counts)?;
        let summary = format!(
            "UNCHANGED={} MODIFIED={} CREATED={} DELETED={}",
            counts.unchanged, counts.modified, counts.created, counts.deleted
        );
        writeln!(out, "{summary}")?;
        out.flush()?;
        logger
            .write(Level::Info, &summary)
            .map_err(BaselineFailure::Log)?;
        Ok(if counts.has_changes() { 5 } else { 0 })
    } else {
        baseline::write_new(path, &current)?;
        history.add_snapshot(&current);
        writeln!(
            out,
            "Baseline created: {} files={}",
            EscapedPath(path),
            summary.files
        )?;
        out.flush()?;
        logger
            .write(
                Level::Info,
                &format!("Baseline created: {}", EscapedPath(path)),
            )
            .map_err(BaselineFailure::Log)?;
        Ok(0)
    }
}

fn run_baseline(command: BaselineCommand, open: OpenHistory) -> Result<u8, BaselineFailure> {
    let (target, path, verify) = match command {
        BaselineCommand::Create { target, output } => (target, output, false),
        BaselineCommand::Verify { target, baseline } => (target, baseline, true),
    };
    let path = path.unwrap_or_else(|| PathBuf::from("baseline.json"));
    if let Some(config) = load_target_config(&target)? {
        return configured_baseline(&target, config, &path, verify, open);
    }
    let root = scanner::validate_root(legacy_folder(&target)?)?;
    let mut logger = ScanLog::open(std::slice::from_ref(&root)).map_err(BaselineFailure::Log)?;
    logger
        .write(
            Level::Info,
            &format!("Baseline operation started: {}", EscapedPath(&root)),
        )
        .map_err(BaselineFailure::Log)?;
    let path = baseline::outside_path(&root, &path)?;
    let old = verify.then(|| baseline::read(&root, &path)).transpose()?;
    let mut history = RunHistory::open(&target, std::slice::from_ref(&root), Some(&path), open)?;
    let result = baseline_operation(&path, old, &root, &mut logger, &mut history);
    match history.finish(result) {
        Err(BaselineFailure::Fatal(error)) => {
            logger
                .write(Level::Error, &format!("Baseline failed: {error:?}"))
                .map_err(BaselineFailure::Log)?;
            Err(BaselineFailure::Fatal(error))
        }
        result => result,
    }
}

fn baseline_exit(result: Result<u8, BaselineFailure>) -> u8 {
    let (code, error) = match result {
        Ok(code) => return code,
        Err(BaselineFailure::Fatal(error)) => (1, error),
        Err(BaselineFailure::Log(error)) => (4, error),
    };
    match writeln!(io::stderr().lock(), "Baseline failed: {error:?}") {
        Ok(()) => code,
        Err(_) => 4,
    }
}

pub(crate) fn run_cli(args: impl IntoIterator<Item = OsString>, open: OpenHistory) -> u8 {
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => {
            let code = if error.use_stderr() { 2 } else { 0 };
            return if error.print().is_ok() { code } else { 1 };
        }
    };
    match cli.command {
        Command::Watch {
            config,
            profile,
            interval,
        } => command_exit(run_watch(&config, &profile, interval, open), "Watch failed"),
        Command::Baseline { command } => baseline_exit(run_baseline(command, open)),
        Command::Scan { target } => command_exit(run_scan(&target, open), "Scan failed"),
        Command::History { limit, db, config } => command_exit(
            show_history(config.as_deref(), db.as_deref(), limit, open),
            "History failed",
        ),
    }
}

fn run_watch(
    path: &Path,
    profile: &str,
    interval: Option<u64>,
    open: OpenHistory,
) -> io::Result<u8> {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    let mut config = config::load(path, profile)?;
    if let Some(interval) = interval {
        config.watch.interval_seconds = interval;
    }
    let db = storage::database_path(Some(path), None)?;
    storage::validate_location(&db, &config.folders, None)?;
    let mut history = open(&db, true)?;
    let mut logger = ScanLog::open(&config.folders)?;
    let stop = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stop);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed)).map_err(io::Error::other)?;
    integrity_guard::watcher::run(&config, &mut history, &stop, |level, message| {
        logger.write(level, message)
    })?;
    Ok(0)
}

fn command_exit(result: io::Result<u8>, label: &str) -> u8 {
    match result {
        Ok(code) => code,
        Err(error) => {
            let label = if error.kind() == io::ErrorKind::PermissionDenied {
                "Access denied"
            } else {
                label
            };
            match writeln!(io::stderr().lock(), "{label}: {error:?}") {
                Ok(()) => 1,
                Err(_) => 4,
            }
        }
    }
}

fn load_target_config(target: &Target) -> io::Result<Option<Config>> {
    target
        .config
        .as_ref()
        .map(|path| config::load(path, target.profile.as_deref().unwrap_or("default")))
        .transpose()
}

fn legacy_folder(target: &Target) -> io::Result<&Path> {
    target
        .folder
        .as_deref()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing folder"))
}

fn configured_baseline(
    target: &Target,
    config: Config,
    path: &Path,
    verify: bool,
    open: OpenHistory,
) -> Result<u8, BaselineFailure> {
    let path = ConfiguredBaseline::outside_path(&config, path)?;
    let old = verify
        .then(|| ConfiguredBaseline::read(&config, &path))
        .transpose()?;
    let mut logger = ScanLog::open(&config.folders).map_err(BaselineFailure::Log)?;
    let mut history = RunHistory::open(target, &config.folders, Some(&path), open)?;
    let result = configured_operation(config, &path, old, &mut logger, &mut history);
    history.finish(result)
}

fn configured_operation(
    config: Config,
    path: &Path,
    old: Option<ConfiguredBaseline>,
    logger: &mut ScanLog,
    history: &mut RunHistory,
) -> Result<u8, BaselineFailure> {
    let mut snapshots = Vec::new();
    for root in &config.folders {
        let mut log_failed = false;
        let result = RootSnapshot::capture(root, &config.filters, |notice| {
            logger.notice(&notice).inspect_err(|_| log_failed = true)
        });
        let (snapshot, summary) = result.map_err(|error| {
            if log_failed {
                BaselineFailure::Log(error)
            } else {
                BaselineFailure::Fatal(error)
            }
        })?;
        logger
            .write(
                Level::Info,
                &format!(
                    "Baseline scan: root={} files={} errors={} skipped={}",
                    EscapedPath(root),
                    summary.files,
                    summary.errors,
                    summary.skipped
                ),
            )
            .map_err(BaselineFailure::Log)?;
        snapshots.push(snapshot);
        history.add_summary(&summary)?;
    }
    if history.scan.summary.errors != 0 {
        logger
            .write(
                Level::Warn,
                "Partial scan: no baseline written or comparison made",
            )
            .map_err(BaselineFailure::Log)?;
        return Ok(3);
    }
    let mut out = io::BufWriter::new(io::stdout().lock());
    let code = if let Some(old) = old {
        let counts = old.compare_records(snapshots, |root, change| {
            writeln!(
                out,
                "{}\troot={}\tpath={}",
                change.status.label(),
                EscapedPath(root),
                EscapedPath(change.path)
            )?;
            history.add_change(root, &change);
            Ok(())
        })?;
        let mut changed = false;
        for (root, counts) in counts {
            writeln!(
                out,
                "root={} UNCHANGED={} MODIFIED={} CREATED={} DELETED={}",
                EscapedPath(&root),
                counts.unchanged,
                counts.modified,
                counts.created,
                counts.deleted
            )?;
            changed |= counts.has_changes();
            history.add_counts(&counts)?;
        }
        if changed {
            5
        } else {
            0
        }
    } else {
        for snapshot in &snapshots {
            history.add_snapshot(snapshot.snapshot());
        }
        ConfiguredBaseline::write(config, path, snapshots)?;
        writeln!(out, "Baseline created: {}", EscapedPath(path))?;
        0
    };
    out.flush()?;
    Ok(code)
}

type OpenHistory = fn(&Path, bool) -> io::Result<History>;

struct RunHistory {
    history: History,
    scan: Scan,
    events: Vec<Event>,
}

impl RunHistory {
    fn open(
        target: &Target,
        roots: &[PathBuf],
        baseline_path: Option<&Path>,
        open: OpenHistory,
    ) -> io::Result<Self> {
        let path = storage::database_path(target.config.as_deref(), target.db.as_deref())?;
        let path = match roots {
            [root] if target.config.is_none() && target.db.is_none() && path.starts_with(root) => {
                root.parent()
                    .map_or(path, |parent| parent.join("integrityguard.db"))
            }
            _ => path,
        };
        storage::validate_location(&path, roots, baseline_path)?;
        let root = if let [root] = roots {
            root.to_string_lossy().into_owned()
        } else {
            serde_json::to_string(
                &roots
                    .iter()
                    .map(|root| root.to_string_lossy())
                    .collect::<Vec<_>>(),
            )
            .map_err(io::Error::other)?
        };
        let scan = Scan::new(root);
        Ok(Self {
            history: open(&path, true)?,
            scan,
            events: Vec::new(),
        })
    }

    fn add_summary(&mut self, summary: &ScanSummary) -> io::Result<()> {
        add_count(&mut self.scan.summary.files, summary.files)?;
        add_count(&mut self.scan.summary.errors, summary.errors)?;
        add_count(&mut self.scan.summary.skipped, summary.skipped)
    }

    fn add_counts(&mut self, counts: &compare::Counts) -> io::Result<()> {
        add_count(&mut self.scan.changes.unchanged, counts.unchanged)?;
        add_count(&mut self.scan.changes.modified, counts.modified)?;
        add_count(&mut self.scan.changes.created, counts.created)?;
        add_count(&mut self.scan.changes.deleted, counts.deleted)
    }

    fn add_snapshot(&mut self, snapshot: &baseline::Baseline) {
        self.events.extend(snapshot.files.iter().map(|file| {
            Event {
                path: snapshot
                    .root
                    .join(&file.path)
                    .to_string_lossy()
                    .into_owned(),
                status: "BASELINED",
                old_hash: None,
                new_hash: Some(file.sha256.clone()),
                size: Some(file.size),
            }
        }));
    }

    fn add_change(&mut self, root: &Path, change: &compare::Change<'_>) {
        self.events.push(Event {
            path: root.join(change.path).to_string_lossy().into_owned(),
            status: change.status.label(),
            old_hash: change.before.map(|file| file.sha256.clone()),
            new_hash: change.after.map(|file| file.sha256.clone()),
            size: change.after.or(change.before).map(|file| file.size),
        });
    }

    fn finish<E: From<io::Error>>(mut self, result: Result<u8, E>) -> Result<u8, E> {
        if result.is_err() {
            add_count(&mut self.scan.summary.errors, 1)?;
            self.scan.changes = compare::Counts::default();
            self.events.clear();
        }
        self.history.record(&self.scan, &self.events)?;
        result
    }
}

fn add_count(total: &mut u64, count: u64) -> io::Result<()> {
    *total = total
        .checked_add(count)
        .ok_or_else(|| io::Error::other("History counter overflow"))?;
    Ok(())
}

fn show_history(
    config: Option<&Path>,
    db: Option<&Path>,
    limit: u32,
    open: OpenHistory,
) -> io::Result<u8> {
    let path = storage::database_path(config, db)?;
    let history = open(&path, false)?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    for (id, scan) in history.recent(limit)? {
        if let Some((end, reason)) = history.gap_details(id)? {
            writeln!(
                out,
                "id={id}\tMONITORING_GAP\tstart={:?}\tend={end:?}\troot={:?}\treason={reason:?}",
                scan.started_utc, scan.root
            )?;
            continue;
        }
        writeln!(out, "id={id}\tstarted_utc={:?}\troot={:?}\tfiles={} errors={} skipped={} unchanged={} modified={} created={} deleted={}",
            scan.started_utc, scan.root, scan.summary.files, scan.summary.errors, scan.summary.skipped,
            scan.changes.unchanged, scan.changes.modified, scan.changes.created, scan.changes.deleted)?;
    }
    out.flush()?;
    Ok(0)
}
