//! Versioned JSON profiles for user-selected folders and pre-hash filters.

use crate::scanner;
use glob::Pattern;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

const MAX_CONFIG_BYTES: u64 = 1_048_576;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    profiles: BTreeMap<String, Profile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    folders: Vec<PathBuf>,
    #[serde(default)]
    include_extensions: BTreeSet<String>,
    #[serde(default)]
    exclude_patterns: BTreeSet<String>,
    max_file_size: Option<u64>,
    #[serde(default)]
    watch: WatchSettings,
}

#[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct FilterSettings {
    #[serde(default)]
    include_extensions: BTreeSet<String>,
    #[serde(default)]
    exclude_patterns: BTreeSet<String>,
    max_file_size: Option<u64>,
}

/// Monitoring settings for a selected profile.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WatchSettings {
    pub interval_seconds: u64,
    pub debounce_ms: u64,
}

impl Default for WatchSettings {
    fn default() -> Self {
        Self {
            interval_seconds: 300,
            debounce_ms: 1_000,
        }
    }
}

pub struct Config {
    pub folders: Vec<PathBuf>,
    pub filters: Filters,
    pub watch: WatchSettings,
}

pub struct Filters {
    pub(crate) settings: FilterSettings,
    patterns: Vec<Pattern>,
}

impl Filters {
    fn new(settings: FilterSettings) -> io::Result<Self> {
        if settings.include_extensions.iter().any(|value| {
            value.is_empty()
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        }) {
            return Err(invalid("Invalid include extension"));
        }
        let patterns = settings
            .exclude_patterns
            .iter()
            .map(|pattern| {
                if pattern.is_empty() || pattern.contains(['/', '\\', '\0']) {
                    return Err(invalid("Expected a glob for a file or directory name"));
                }
                Pattern::new(pattern).map_err(|_| invalid("Invalid exclude glob"))
            })
            .collect::<io::Result<_>>()?;
        Ok(Self { settings, patterns })
    }

    pub(crate) fn excludes_name(&self, name: &std::ffi::OsStr) -> bool {
        name.to_str()
            .is_some_and(|name| self.patterns.iter().any(|pattern| pattern.matches(name)))
    }

    pub(crate) fn includes_extension(&self, path: &Path) -> bool {
        self.settings.include_extensions.is_empty()
            || path
                .extension()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|extension| {
                    self.settings
                        .include_extensions
                        .iter()
                        .any(|included| included.eq_ignore_ascii_case(extension))
                })
    }

    pub(crate) fn max_file_size(&self) -> Option<u64> {
        self.settings.max_file_size
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Read a JSON config, validate its profiles and resolve the selected roots.
///
/// # Errors
/// Returns an error for invalid configuration, unknown profile or invalid roots.
pub fn load(path: &Path, profile: &str) -> io::Result<Config> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || scanner::is_link_or_reparse(&meta) {
        return Err(invalid("Config must be a regular file, not a link"));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_CONFIG_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_err(io::Error::other)? > MAX_CONFIG_BYTES {
        return Err(invalid("Config exceeds the 1 MiB size limit"));
    }
    let document: Document =
        serde_json::from_slice(&bytes).map_err(|_| invalid("Invalid config JSON"))?;
    if document.version != 1 || !document.profiles.contains_key("default") {
        return Err(invalid(
            "Unsupported config version or missing default profile",
        ));
    }
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let mut selected = None;
    for (name, entry) in document.profiles {
        if name.is_empty()
            || entry.folders.is_empty()
            || entry
                .folders
                .iter()
                .any(|folder| folder.as_os_str().is_empty())
        {
            return Err(invalid(
                "Expected a named profile with a nonempty folder list",
            ));
        }
        let filters = Filters::new(FilterSettings {
            include_extensions: entry.include_extensions,
            exclude_patterns: entry.exclude_patterns,
            max_file_size: entry.max_file_size,
        })?;
        if name == profile {
            let mut folders = BTreeSet::new();
            for folder in entry.folders {
                let root = scanner::validate_root(&parent.join(folder))?;
                if !folders.insert(root) {
                    return Err(invalid("Duplicate monitored folder"));
                }
            }
            selected = Some(Config {
                folders: folders.into_iter().collect(),
                filters,
                watch: entry.watch,
            });
        }
    }
    selected.ok_or_else(|| invalid("Unknown config profile"))
}

/// One atomic configured baseline covering all roots in the selected profile.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfiguredBaseline {
    version: u32,
    filters: FilterSettings,
    roots: Vec<RootSnapshot>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RootSnapshot {
    snapshot: crate::baseline::Baseline,
    oversized: BTreeSet<PathBuf>,
}

impl ConfiguredBaseline {
    /// Resolve a baseline destination outside every monitored root.
    ///
    /// # Errors
    /// Returns an error if the destination is invalid or inside a root.
    pub fn outside_path(config: &Config, path: &Path) -> io::Result<PathBuf> {
        let mut resolved = None;
        for root in &config.folders {
            resolved = Some(crate::baseline::outside_path(root, path)?);
        }
        resolved.ok_or_else(|| invalid("No monitored folders"))
    }

    /// Load a configured baseline and check that its roots and filters match.
    ///
    /// # Errors
    /// Returns an error for invalid files, schema, roots or filter settings.
    pub fn read(config: &Config, path: &Path) -> io::Result<Self> {
        let path = Self::outside_path(config, path)?;
        let baseline: Self = crate::baseline::read_document(&path)?;
        if baseline.version != 2 || baseline.filters != config.filters.settings {
            return Err(invalid(
                "Configured baseline requires matching filter settings and schema",
            ));
        }
        if !baseline
            .roots
            .iter()
            .map(|root| &root.snapshot.root)
            .eq(&config.folders)
        {
            return Err(invalid(
                "Baseline roots do not match the configured folders",
            ));
        }
        for root in &baseline.roots {
            crate::baseline::validate(&root.snapshot)?;
            if root
                .oversized
                .iter()
                .any(|path| !crate::baseline::valid_relative(path))
                || root
                    .snapshot
                    .files
                    .iter()
                    .any(|file| root.oversized.contains(&file.path))
            {
                return Err(invalid("Invalid size exclusion in baseline"));
            }
        }
        Ok(baseline)
    }

    /// Publish all completed snapshots together without overwriting a baseline.
    ///
    /// # Errors
    /// Returns an error if the destination is invalid, occupied or unwritable.
    pub fn write(config: Config, path: &Path, roots: Vec<RootSnapshot>) -> io::Result<()> {
        let path = Self::outside_path(&config, path)?;
        let document = Self {
            version: 2,
            filters: config.filters.settings,
            roots,
        };
        crate::baseline::write_document(&path, &document)
    }

    /// Compare completed root snapshots, omitting paths above the size limit
    /// in either view, and emit each root's counts.
    ///
    /// # Errors
    /// Returns an error for mismatched roots, invalid records or callback failures.
    pub fn compare(
        self,
        current: Vec<RootSnapshot>,
        mut emit: impl FnMut(&Path, &Path, crate::compare::Status) -> io::Result<()>,
    ) -> io::Result<Vec<(PathBuf, crate::compare::Counts)>> {
        self.compare_records(current, |root, change| {
            emit(root, change.path, change.status)
        })
    }

    /// Compare configured snapshots, exposing the old and new file records.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::compare`].
    pub fn compare_records(
        self,
        current: Vec<RootSnapshot>,
        mut emit: impl FnMut(&Path, crate::compare::Change<'_>) -> io::Result<()>,
    ) -> io::Result<Vec<(PathBuf, crate::compare::Counts)>> {
        if self.roots.len() != current.len() {
            return Err(invalid("Baseline root count changed"));
        }
        self.roots
            .into_iter()
            .zip(current)
            .map(|(mut old, mut new)| {
                old.snapshot
                    .files
                    .retain(|file| !new.oversized.contains(&file.path));
                new.snapshot
                    .files
                    .retain(|file| !old.oversized.contains(&file.path));
                let root = &new.snapshot.root;
                let counts =
                    crate::compare::compare_records(&old.snapshot, &new.snapshot, |change| {
                        emit(root, change)
                    })?;
                Ok((new.snapshot.root, counts))
            })
            .collect()
    }
}

impl RootSnapshot {
    #[must_use]
    pub const fn snapshot(&self) -> &crate::baseline::Baseline {
        &self.snapshot
    }

    /// Capture one root with the selected filters and remember size exclusions.
    ///
    /// # Errors
    /// Returns errors from baseline capture or the notice callback.
    pub fn capture(
        root: &Path,
        filters: &Filters,
        mut notice: impl FnMut(scanner::Notice) -> io::Result<()>,
    ) -> io::Result<(Self, scanner::ScanSummary)> {
        let mut oversized = BTreeSet::new();
        let (snapshot, summary) =
            crate::baseline::capture_filtered(root, Some(filters), |entry| {
                if let scanner::Notice::Skipped {
                    path,
                    reason: scanner::SIZE_EXCLUSION,
                } = &entry
                {
                    let relative = path
                        .strip_prefix(root)
                        .map_err(|_| invalid("Size exclusion outside root"))?;
                    if !crate::baseline::valid_relative(relative) {
                        return Err(invalid(
                            "Size exclusion cannot be represented in baseline JSON",
                        ));
                    }
                    oversized.insert(relative.to_path_buf());
                }
                notice(entry)
            })?;
        Ok((
            Self {
                snapshot,
                oversized,
            },
            summary,
        ))
    }
}
