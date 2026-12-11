//! Versioned, unsigned reference snapshots containing metadata only.

use crate::config::Filters;
use crate::scanner::{self, FileRecord, Notice, ScanSummary};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const FORMAT_VERSION: u32 = 1;
const MAX_BASELINE_BYTES: u64 = 67_108_864;
const READ_LIMIT: u64 = 67_108_865;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTime {
    pub seconds: u64,
    pub nanoseconds: u32,
    pub before_epoch: bool,
}

impl From<SystemTime> for FileTime {
    fn from(value: SystemTime) -> Self {
        let (duration, before_epoch) = match value.duration_since(UNIX_EPOCH) {
            Ok(duration) => (duration, false),
            Err(error) => (error.duration(), true),
        };
        Self {
            seconds: duration.as_secs(),
            nanoseconds: duration.subsec_nanos(),
            before_epoch,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineFile {
    pub path: PathBuf,
    pub size: u64,
    pub mtime: FileTime,
    pub sha256: String,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub version: u32,
    pub created_utc: DateTime<Utc>,
    pub root: PathBuf,
    pub files: Vec<BaselineFile>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn valid_relative(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.to_str().is_none_or(|text| text.contains('\0')) {
        return false;
    }
    let mut rebuilt = PathBuf::new();
    for component in path.components() {
        if let Component::Normal(part) = component {
            rebuilt.push(part);
        } else {
            return false;
        }
    }
    rebuilt.as_os_str() == path.as_os_str()
}

impl BaselineFile {
    fn from_record(root: &Path, record: FileRecord) -> io::Result<Self> {
        let path = record
            .path
            .strip_prefix(root)
            .map_err(|_| invalid("Scanner returned a path outside the root"))?
            .to_path_buf();
        if !valid_relative(&path) {
            return Err(invalid("File path cannot be represented in baseline JSON"));
        }
        Ok(Self {
            path,
            size: record.size,
            mtime: record.mtime.into(),
            sha256: record.sha256,
        })
    }
}

/// Capture regular-file metadata using the unchanged streaming scanner.
///
/// # Errors
/// Returns root, representation, or scanner/callback errors. A nonzero summary
/// error count means the snapshot is incomplete and must not be used.
pub fn capture(
    root: &Path,
    notice: impl FnMut(Notice) -> io::Result<()>,
) -> io::Result<(Baseline, ScanSummary)> {
    capture_filtered(root, None, notice)
}

pub(crate) fn capture_filtered(
    root: &Path,
    filters: Option<&Filters>,
    notice: impl FnMut(Notice) -> io::Result<()>,
) -> io::Result<(Baseline, ScanSummary)> {
    let root = scanner::validate_root(root)?;
    if root.to_str().is_none() {
        return Err(invalid("Root cannot be represented in baseline JSON"));
    }
    let created_utc = Utc::now();
    let mut files = Vec::new();
    let summary = scanner::scan_filtered(
        &root,
        filters,
        |record| {
            files.push(BaselineFile::from_record(&root, record)?);
            Ok(())
        },
        notice,
    )?;
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let baseline = Baseline {
        version: FORMAT_VERSION,
        created_utc,
        root,
        files,
    };
    validate(&baseline)?;
    Ok((baseline, summary))
}

/// Reject invalid format versions, paths, duplicates and hash/time values.
///
/// # Errors
/// Returns invalid data if the document violates the snapshot schema.
pub fn validate(baseline: &Baseline) -> io::Result<()> {
    if baseline.version != FORMAT_VERSION
        || !baseline.root.is_absolute()
        || baseline.root.to_str().is_none()
    {
        return Err(invalid("Unsupported baseline version or invalid root"));
    }
    let mut seen = BTreeSet::new();
    for file in &baseline.files {
        if !valid_relative(&file.path)
            || !seen.insert(file.path.as_path())
            || file.mtime.nanoseconds >= 1_000_000_000
            || (file.mtime.before_epoch && file.mtime.seconds == 0 && file.mtime.nanoseconds == 0)
            || file.sha256.len() != 64
            || !file
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(invalid("Invalid or duplicate baseline record"));
        }
    }
    Ok(())
}

/// Resolve an existing parent directory and require a destination outside root.
///
/// # Errors
/// Returns an error for missing parents, invalid names or paths inside root.
pub fn outside_path(root: &Path, path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| invalid("Expected a baseline file name"))?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let resolved = fs::canonicalize(parent)?.join(name);
    if resolved.starts_with(root) {
        return Err(invalid("Baseline must be outside the monitored root"));
    }
    Ok(resolved)
}

/// Publish a completed temporary baseline without replacing an existing file.
///
/// # Errors
/// Returns an error on invalid data, an existing destination, or I/O failure.
pub fn write_new(path: &Path, baseline: &Baseline) -> io::Result<()> {
    validate(baseline)?;
    let path = outside_path(&baseline.root, path)?;
    write_document(&path, baseline)
}

pub(crate) fn write_document(path: &Path, document: &impl Serialize) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid("Missing baseline parent"))?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(temp.as_file_mut(), document)
        .map_err(|_| invalid("Could not serialize or write baseline"))?;
    temp.as_file_mut().write_all(b"\n")?;
    temp.as_file_mut().flush()?;
    if temp.as_file().metadata()?.len() > MAX_BASELINE_BYTES {
        return Err(invalid("Baseline exceeds the 64 MiB format limit"));
    }
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path).map_err(|error| error.error)?;
    Ok(())
}

/// Load an unsigned baseline from a regular file outside the monitored root.
///
/// # Errors
/// Returns an error for I/O, oversized input, malformed JSON or invalid schema.
pub fn read(root: &Path, path: &Path) -> io::Result<Baseline> {
    let path = outside_path(root, path)?;
    let baseline: Baseline = read_document(&path)?;
    validate(&baseline)?;
    if baseline.root != root {
        return Err(invalid("Baseline root does not match the selected folder"));
    }
    Ok(baseline)
}

pub(crate) fn read_document<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || scanner::is_link_or_reparse(&meta) {
        return Err(invalid("Baseline must be a regular file, not a link"));
    }
    let file = File::open(path)?;
    if file.metadata()?.len() > MAX_BASELINE_BYTES {
        return Err(invalid("Baseline exceeds the 64 MiB format limit"));
    }
    let mut bytes = Vec::new();
    file.take(READ_LIMIT).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_err(io::Error::other)? > MAX_BASELINE_BYTES {
        return Err(invalid("Baseline exceeds the 64 MiB format limit"));
    }
    // Do not echo untrusted JSON values in diagnostics or logs.
    serde_json::from_slice(&bytes).map_err(|_| invalid("Invalid baseline JSON"))
}
