use clap::Parser;
use integrity_guard::cli::{Cli, Command};
use integrity_guard::scanner::{self, Notice};
use log::Level;
use std::env;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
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
    fn open(root: &Path) -> io::Result<Self> {
        let cwd = fs::canonicalize(env::current_dir()?)?;
        let directory = if cwd.starts_with(root) {
            fs::canonicalize(env::temp_dir())?
        } else {
            cwd
        };
        if directory.starts_with(root) {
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

fn run_scan(folder: &Path) -> io::Result<u8> {
    let root = scanner::validate_root(folder)?;
    let mut logger = ScanLog::open(&root)?;
    logger.write(
        Level::Info,
        &format!("Scan started: {}", EscapedPath(&root)),
    )?;
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let result = scanner::scan(
        &root,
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
        Command::Scan { folder } => match run_scan(&folder) {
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
