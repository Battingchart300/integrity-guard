//! Deterministic comparison of two complete reference snapshots.

use crate::baseline::{self, Baseline, BaselineFile};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Unchanged,
    Modified,
    Created,
    Deleted,
}

impl Status {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unchanged => "UNCHANGED",
            Self::Modified => "MODIFIED",
            Self::Created => "CREATED",
            Self::Deleted => "DELETED",
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub unchanged: u64,
    pub modified: u64,
    pub created: u64,
    pub deleted: u64,
}

impl Counts {
    fn record(&mut self, status: Status) -> io::Result<()> {
        let count = match status {
            Status::Unchanged => &mut self.unchanged,
            Status::Modified => &mut self.modified,
            Status::Created => &mut self.created,
            Status::Deleted => &mut self.deleted,
        };
        *count = count
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Comparison counter overflow"))?;
        Ok(())
    }

    #[must_use]
    pub const fn has_changes(&self) -> bool {
        self.modified != 0 || self.created != 0 || self.deleted != 0
    }
}

/// Compare complete snapshots, emitting each path once in sorted order.
/// Modification time alone is not a content modification. Renames are not inferred.
///
/// # Errors
/// Returns an error for invalid snapshots, different roots or a callback failure.
pub fn compare(
    old: &Baseline,
    current: &Baseline,
    mut emit: impl FnMut(&Path, Status) -> io::Result<()>,
) -> io::Result<Counts> {
    compare_records(old, current, |change| emit(change.path, change.status))
}

pub struct Change<'a> {
    pub path: &'a Path,
    pub status: Status,
    pub before: Option<&'a BaselineFile>,
    pub after: Option<&'a BaselineFile>,
}

/// Compare snapshots with the old and new file records available to the callback.
///
/// # Errors
/// Returns the same errors as [compare].
pub fn compare_records(
    old: &Baseline,
    current: &Baseline,
    mut emit: impl FnMut(Change<'_>) -> io::Result<()>,
) -> io::Result<Counts> {
    baseline::validate(old)?;
    baseline::validate(current)?;
    if old.root != current.root {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Cannot compare different roots",
        ));
    }
    let old_files: BTreeMap<_, _> = old.files.iter().map(|f| (f.path.as_path(), f)).collect();
    let new_files: BTreeMap<_, _> = current
        .files
        .iter()
        .map(|f| (f.path.as_path(), f))
        .collect();
    let paths: BTreeSet<_> = old_files.keys().chain(new_files.keys()).copied().collect();
    let mut counts = Counts::default();
    for path in paths {
        let before = old_files.get(path).copied();
        let after = new_files.get(path).copied();
        let status = match (before, after) {
            (Some(before), Some(after)) => {
                if before.sha256 == after.sha256 && before.size == after.size {
                    Status::Unchanged
                } else {
                    Status::Modified
                }
            }
            (None, Some(_)) => Status::Created,
            (Some(_), None) => Status::Deleted,
            (None, None) => return Err(io::Error::other("Missing comparison record")),
        };
        emit(Change {
            path,
            status,
            before,
            after,
        })?;
        counts.record(status)?;
    }
    Ok(counts)
}
