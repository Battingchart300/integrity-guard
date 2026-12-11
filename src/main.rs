use clap::Parser;
use integrity_guard::baseline;
use integrity_guard::cli::{BaselineCommand, Cli, Command, Target};
use integrity_guard::compare;
use integrity_guard::config::{self, Config, ConfiguredBaseline, Filters, RootSnapshot};
use integrity_guard::scanner::{self, Notice};
use log::Level;
use std::env;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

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

fn run_scan(target: &Target) -> io::Result<u8> {
    let (roots, filters) = if let Some(config) = load_target_config(target)? {
        (config.folders, Some(config.filters))
    } else {
        (vec![scanner::validate_root(legacy_folder(target)?)?], None)
    };
    let mut logger = ScanLog::open(&roots)?;
    let mut code = 0;
    for root in roots {
        code = code.max(scan_root(&root, filters.as_ref(), &mut logger)?);
    }
    Ok(code)
}

fn scan_root(root: &Path, filters: Option<&Filters>, logger: &mut ScanLog) -> io::Result<u8> {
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
            out.flush()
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
            Ok(if summary.errors == 0 { 0 } else { 3 })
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
    verify: bool,
    root: &Path,
    logger: &mut ScanLog,
) -> Result<u8, BaselineFailure> {
    // Load the existing baseline before scanning, or validate the output path.
    let path = baseline::outside_path(root, path)?;
    let old = verify.then(|| baseline::read(root, &path)).transpose()?;
    let (current, summary) = capture_logged(root, logger)?;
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
        let counts = compare::compare(&old, &current, |path, status| {
            writeln!(out, "{}\tpath={}", status.label(), EscapedPath(path))
        })?;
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
        baseline::write_new(&path, &current)?;
        writeln!(
            out,
            "Baseline created: {} files={}",
            EscapedPath(&path),
            summary.files
        )?;
        out.flush()?;
        logger
            .write(
                Level::Info,
                &format!("Baseline created: {}", EscapedPath(&path)),
            )
            .map_err(BaselineFailure::Log)?;
        Ok(0)
    }
}

fn run_baseline(command: BaselineCommand) -> Result<u8, BaselineFailure> {
    let (target, path, verify) = match command {
        BaselineCommand::Create { target, output } => (target, output, false),
        BaselineCommand::Verify { target, baseline } => (target, baseline, true),
    };
    let path = path.unwrap_or_else(|| PathBuf::from("baseline.json"));
    if let Some(config) = load_target_config(&target)? {
        return configured_baseline(config, &path, verify);
    }
    let root = scanner::validate_root(legacy_folder(&target)?)?;
    let mut logger = ScanLog::open(std::slice::from_ref(&root)).map_err(BaselineFailure::Log)?;
    logger
        .write(
            Level::Info,
            &format!("Baseline operation started: {}", EscapedPath(&root)),
        )
        .map_err(BaselineFailure::Log)?;
    match baseline_operation(&path, verify, &root, &mut logger) {
        Err(BaselineFailure::Fatal(error)) => {
            logger
                .write(Level::Error, &format!("Baseline failed: {error:?}"))
                .map_err(BaselineFailure::Log)?;
            Err(BaselineFailure::Fatal(error))
        }
        result => result,
    }
}

fn baseline_exit(result: Result<u8, BaselineFailure>) -> ExitCode {
    let (code, error) = match result {
        Ok(code) => return ExitCode::from(code),
        Err(BaselineFailure::Fatal(error)) => (1, error),
        Err(BaselineFailure::Log(error)) => (4, error),
    };
    match writeln!(io::stderr().lock(), "Baseline failed: {error:?}") {
        Ok(()) => ExitCode::from(code),
        Err(_) => ExitCode::from(4),
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let code = if error.use_stderr() { 2 } else { 0 };
            return if error.print().is_ok() {
                ExitCode::from(code)
            } else {
                ExitCode::FAILURE
            };
        }
    };
    match cli.command {
        Command::Baseline { command } => baseline_exit(run_baseline(command)),
        Command::Scan { target } => match run_scan(&target) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                let label = if error.kind() == io::ErrorKind::PermissionDenied {
                    "Access denied"
                } else {
                    "Scan failed"
                };
                match writeln!(io::stderr().lock(), "{label}: {error:?}") {
                    Ok(()) => ExitCode::FAILURE,
                    Err(_) => ExitCode::from(4),
                }
            }
        },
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

fn configured_baseline(config: Config, path: &Path, verify: bool) -> Result<u8, BaselineFailure> {
    let path = ConfiguredBaseline::outside_path(&config, path)?;
    let old = verify
        .then(|| ConfiguredBaseline::read(&config, &path))
        .transpose()?;
    let mut logger = ScanLog::open(&config.folders).map_err(BaselineFailure::Log)?;
    let mut snapshots = Vec::new();
    let mut partial = false;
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
        partial |= summary.errors != 0;
    }
    if partial {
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
        let counts = old.compare(snapshots, |root, path, status| {
            writeln!(
                out,
                "{}\troot={}\tpath={}",
                status.label(),
                EscapedPath(root),
                EscapedPath(path)
            )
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
        }
        if changed {
            5
        } else {
            0
        }
    } else {
        ConfiguredBaseline::write(config, &path, snapshots)?;
        writeln!(out, "Baseline created: {}", EscapedPath(&path))?;
        0
    };
    out.flush()?;
    Ok(code)
}
