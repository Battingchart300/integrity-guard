//! Best-effort scanner for a stable, user-controlled filesystem.

use crate::config::Filters;
use crate::integrity::sha256_reader;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, PartialEq, Eq)]
pub struct FileRecord {
    pub path: PathBuf,
    pub size: u64,
    pub mtime: SystemTime,
    pub sha256: String,
}

#[derive(Debug)]
pub enum Notice {
    Error { path: PathBuf, error: io::Error },
    Skipped { path: PathBuf, reason: &'static str },
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ScanSummary {
    pub files: u64,
    pub errors: u64,
    pub skipped: u64,
}

/// Recognize symbolic links and Windows reparse points.
#[must_use]
pub fn is_link_or_reparse(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Resolve a real directory selected by the user.
///
/// # Errors
/// Returns an error for missing, inaccessible, or non-directory roots and links.
pub fn validate_root(root: &Path) -> io::Result<PathBuf> {
    let meta = fs::symlink_metadata(root)?;
    if is_link_or_reparse(&meta) || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a real directory, not a link or reparse point",
        ));
    }
    fs::canonicalize(root)
}

fn increment(counter: &mut u64) -> io::Result<()> {
    *counter = counter
        .checked_add(1)
        .ok_or_else(|| io::Error::other("Scan counter overflow"))?;
    Ok(())
}

pub(crate) const SIZE_EXCLUSION: &str = "exceeds configured file size";

pub(crate) fn scan_file(path: &Path, max_size: Option<u64>) -> io::Result<Option<FileRecord>> {
    let mut file = File::open(path)?;
    let before = file.metadata()?;
    if !before.is_file() || is_link_or_reparse(&before) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Not a regular file",
        ));
    }
    if max_size.is_some_and(|limit| before.len() > limit) {
        return Ok(None);
    }
    let mtime = before.modified()?;
    let (sha256, size) = if let Some(limit) = max_size {
        sha256_reader(&mut (&mut file).take(limit))?
    } else {
        sha256_reader(&mut file)?
    };
    let after = file.metadata()?;
    if before.len() != after.len() || size != after.len() || mtime != after.modified()? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "File changed during hashing; scan again",
        ));
    }
    Ok(Some(FileRecord {
        path: path.to_path_buf(),
        size,
        mtime,
        sha256,
    }))
}

fn emit_error(
    summary: &mut ScanSummary,
    notice: &mut impl FnMut(Notice) -> io::Result<()>,
    path: PathBuf,
    error: io::Error,
) -> io::Result<()> {
    increment(&mut summary.errors)?;
    notice(Notice::Error { path, error })
}

fn emit_skip(
    summary: &mut ScanSummary,
    notice: &mut impl FnMut(Notice) -> io::Result<()>,
    path: PathBuf,
    reason: &'static str,
) -> io::Result<()> {
    increment(&mut summary.skipped)?;
    notice(Notice::Skipped { path, reason })
}

/// Scan regular files, reporting each result and issue through fallible callbacks.
///
/// Child I/O failures are part of the partial-result contract: each is emitted
/// and counted. Intentional link/special-file exclusions are counted separately.
/// Root failures, callback failures and counter overflow terminate the scan.
/// No recursive calls and no retained file contents or full record collection.
///
/// # Errors
/// Returns an error if the root cannot be scanned, a callback fails, or a
/// counter overflows. A successful result may still describe a partial scan.
pub fn scan(
    root: &Path,
    record: impl FnMut(FileRecord) -> io::Result<()>,
    notice: impl FnMut(Notice) -> io::Result<()>,
) -> io::Result<ScanSummary> {
    scan_filtered(root, None, record, notice)
}

/// Scan with optional configuration filters applied before hashing.
///
/// # Errors
/// Returns the same root, callback and counter errors as [scan].
pub fn scan_filtered(
    root: &Path,
    filters: Option<&Filters>,
    mut record: impl FnMut(FileRecord) -> io::Result<()>,
    mut notice: impl FnMut(Notice) -> io::Result<()>,
) -> io::Result<ScanSummary> {
    let root = validate_root(root)?;
    let mut summary = ScanSummary::default();
    let mut pending = vec![root.clone()];
    while let Some(directory) = pending.pop() {
        // Recheck queued directories; this reduces, but cannot eliminate, races.
        match fs::symlink_metadata(&directory) {
            Ok(meta) if is_link_or_reparse(&meta) || !meta.is_dir() => {
                let error = io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Directory changed before traversal",
                );
                if directory == root {
                    return Err(error);
                }
                emit_error(&mut summary, &mut notice, directory, error)?;
                continue;
            }
            Ok(_) => {}
            Err(error) if directory == root => return Err(error),
            Err(error) => {
                emit_error(&mut summary, &mut notice, directory, error)?;
                continue;
            }
        }
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if directory == root => return Err(error),
            Err(error) => {
                emit_error(&mut summary, &mut notice, directory, error)?;
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    emit_error(&mut summary, &mut notice, directory.clone(), error)?;
                    continue;
                }
            };
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(error) => {
                    emit_error(&mut summary, &mut notice, path, error)?;
                    continue;
                }
            };
            if is_link_or_reparse(&meta) {
                emit_skip(&mut summary, &mut notice, path, "link or reparse point")?;
            } else if filters.is_some_and(|filters| filters.excludes_name(&entry.file_name())) {
                emit_skip(
                    &mut summary,
                    &mut notice,
                    path,
                    "matches configured exclude pattern",
                )?;
            } else if meta.is_dir() {
                pending.push(path);
            } else if meta.is_file() {
                if filters.is_some_and(|filters| !filters.includes_extension(&path)) {
                    emit_skip(
                        &mut summary,
                        &mut notice,
                        path,
                        "extension is outside configured include list",
                    )?;
                    continue;
                }
                let max_size = filters.and_then(Filters::max_file_size);
                let result = if max_size.is_some_and(|limit| meta.len() > limit) {
                    Ok(None)
                } else {
                    scan_file(&path, max_size)
                };
                match result {
                    Ok(None) => emit_skip(&mut summary, &mut notice, path, SIZE_EXCLUSION)?,
                    Ok(Some(file)) => {
                        record(file)?;
                        increment(&mut summary.files)?;
                    }
                    Err(error) => emit_error(&mut summary, &mut notice, path, error)?,
                }
            } else {
                emit_skip(&mut summary, &mut notice, path, "non-regular file")?;
            }
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_overflow_does_not_wrap() {
        let mut counter = u64::MAX;
        let result = increment(&mut counter);
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Other));
        assert_eq!(counter, u64::MAX);
    }
}
