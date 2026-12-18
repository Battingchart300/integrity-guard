//! Native notifications reconciled against a per-session SHA-256 reference.

use crate::{
    config::{Config, Filters},
    scanner::{self, FileRecord, Notice, ScanSummary},
    scheduler::Scheduler,
    storage::{Event, History, Scan},
};
use chrono::{DateTime, SecondsFormat, Utc};
use log::Level;
use notify::{
    event::{AccessKind, AccessMode, ModifyKind, RenameMode},
    EventKind, RecommendedWatcher, RecursiveMode, Watcher,
};
use same_file::Handle;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, TrySendError},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

const CAPACITY: usize = 4096;
const TICK: Duration = Duration::from_millis(50);
type Logger<'a> = dyn FnMut(Level, &str) -> io::Result<()> + 'a;
type Files = BTreeMap<PathBuf, FileRecord>;
type Message = notify::Result<notify::Event>;

#[derive(Default)]
struct Snapshot {
    files: Files,
    oversized: BTreeSet<PathBuf>,
}

impl Snapshot {
    fn scan(
        &mut self,
        root: &Path,
        filters: &Filters,
        log: &mut Logger<'_>,
    ) -> io::Result<ScanSummary> {
        if scanner::validate_root(root)? != root {
            return Err(io::Error::other("Monitored directory changed location"));
        }
        scanner::scan_filtered(
            root,
            Some(filters),
            |file| {
                self.files.insert(file.path.clone(), file);
                Ok(())
            },
            |notice| match notice {
                Notice::Error { path, error } => log(
                    Level::Warn,
                    &format!("Watch scan error: {:?}: {error:?}", path.to_string_lossy()),
                ),
                Notice::Skipped {
                    path,
                    reason: scanner::SIZE_EXCLUSION,
                } => {
                    self.oversized.insert(path);
                    Ok(())
                }
                Notice::Skipped { .. } => Ok(()),
            },
        )
    }
}

struct Pending {
    observed: Instant,
    structural: bool,
    retried: bool,
}

struct Monitor<'a> {
    config: &'a Config,
    history: &'a mut History,
    log: &'a mut Logger<'a>,
    roots: String,
    known: Files,
    pending: BTreeMap<PathBuf, Pending>,
}

impl Monitor<'_> {
    fn ingest(&mut self, message: Message) -> io::Result<()> {
        let event = message.map_err(io::Error::other)?;
        if event.need_rescan() {
            return Err(io::Error::other(
                "Native watcher reported lost notifications",
            ));
        }
        let structural = match event.kind {
            EventKind::Access(_) => false,
            EventKind::Modify(kind) => matches!(kind, ModifyKind::Name(_) | ModifyKind::Any),
            _ => true,
        };
        let observed = Instant::now();
        for (index, path) in event.paths.into_iter().enumerate() {
            if self.config.folders.contains(&path) {
                let lost = match event.kind {
                    EventKind::Remove(_)
                    | EventKind::Modify(ModifyKind::Name(RenameMode::From)) => true,
                    EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => index == 0,
                    _ => false,
                };
                if lost {
                    return Err(io::Error::other(format!(
                        "Watched root removed: {:?}",
                        path.to_string_lossy()
                    )));
                }
            } else if self
                .config
                .folders
                .iter()
                .any(|root| path.starts_with(root))
            {
                self.pending
                    .entry(path)
                    .and_modify(|pending| {
                        pending.observed = observed;
                        pending.structural |= structural;
                    })
                    .or_insert(Pending {
                        observed,
                        structural,
                        retried: false,
                    });
                if self.pending.len() > CAPACITY {
                    return Err(io::Error::other("Watch debounce queue overflow"));
                }
            }
        }
        Ok(())
    }

    fn flush(&mut self, force: bool) -> io::Result<()> {
        let now = Instant::now();
        let debounce = Duration::from_millis(self.config.watch.debounce_ms);
        let due: Vec<_> = self
            .pending
            .extract_if(.., |_, pending| {
                force || now.duration_since(pending.observed) >= debounce
            })
            .collect();
        let mut scan = Scan::new(self.roots.clone());
        let mut events = Vec::new();
        let mut failure = None;
        for (path, pending) in due {
            if let Err(error) = self.refresh(&path, pending.structural, &mut scan, &mut events) {
                (self.log)(
                    Level::Warn,
                    &format!("Watch path error: {:?}: {error:?}", path.to_string_lossy()),
                )?;
                if force || pending.retried {
                    failure = Some(error);
                } else {
                    self.pending.insert(
                        path,
                        Pending {
                            observed: Instant::now(),
                            retried: true,
                            ..pending
                        },
                    );
                }
            }
        }
        if !events.is_empty() {
            self.persist(&scan, &events)?;
        }
        failure.map_or(Ok(()), Err)
    }

    fn refresh(
        &mut self,
        path: &Path,
        structural: bool,
        scan: &mut Scan,
        events: &mut Vec<Event>,
    ) -> io::Result<()> {
        let filters = &self.config.filters;
        let Some(root) = self.config.folders.iter().find(|root| {
            path.strip_prefix(root).is_ok_and(|relative| {
                relative.components().all(
                    |part| matches!(part, Component::Normal(name) if !filters.excludes_name(name)),
                )
            })
        }) else {
            return Ok(());
        };
        let mut current = Snapshot::default();
        if let Some(meta) = metadata_below(root, path)? {
            if meta.is_dir() {
                if !structural {
                    return Ok(());
                }
                let summary = current.scan(path, filters, self.log)?;
                if summary.errors != 0 {
                    return Err(io::Error::other("Incomplete watch subtree scan"));
                }
            } else if meta.is_file() && filters.includes_extension(path) {
                if let Some(file) = scanner::scan_file(path, filters.max_file_size())? {
                    current.files.insert(path.to_path_buf(), file);
                } else {
                    current.oversized.insert(path.to_path_buf());
                }
            }
        }
        self.reconcile(path, current, scan, events);
        Ok(())
    }

    fn reconcile(
        &mut self,
        prefix: &Path,
        mut current: Snapshot,
        scan: &mut Scan,
        events: &mut Vec<Event>,
    ) {
        let paths: BTreeSet<_> = self
            .known
            .range(prefix.to_path_buf()..)
            .map(|(path, _)| path)
            .take_while(|path| path.starts_with(prefix))
            .chain(current.files.keys())
            .cloned()
            .collect();
        for path in paths {
            if !current.oversized.contains(&path)
                && !path
                    .ancestors()
                    .any(|ancestor| self.pending.contains_key(ancestor))
            {
                self.update(&path, current.files.remove(&path), scan, events);
            }
        }
    }

    fn update(
        &mut self,
        path: &Path,
        current: Option<FileRecord>,
        scan: &mut Scan,
        events: &mut Vec<Event>,
    ) {
        let old = self.known.remove(path);
        let change = match (&old, &current) {
            (None, Some(_)) => Some(("CREATED", &mut scan.changes.created)),
            (Some(_), None) => Some(("DELETED", &mut scan.changes.deleted)),
            (Some(before), Some(after))
                if before.sha256 != after.sha256 || before.size != after.size =>
            {
                Some(("MODIFIED", &mut scan.changes.modified))
            }
            _ => None,
        };
        if let Some((status, count)) = change {
            *count = count.saturating_add(1);
            events.push(Event {
                path: path.to_string_lossy().into_owned(),
                status,
                old_hash: old.map(|file| file.sha256),
                new_hash: current.as_ref().map(|file| file.sha256.clone()),
                size: current.as_ref().map(|file| file.size),
            });
        }
        if let Some(file) = current {
            self.known.insert(path.to_path_buf(), file);
        }
    }

    fn persist(&mut self, scan: &Scan, events: &[Event]) -> io::Result<()> {
        self.history.record(scan, events)?;
        for event in events {
            (self.log)(
                Level::Info,
                &format!("{} path={:?}", event.status, event.path),
            )?;
        }
        Ok(())
    }

    fn full_scan(&mut self, initial: bool, receiver: &Receiver<Message>) -> io::Result<()> {
        let mut scan = Scan::new(self.roots.clone());
        let mut current = Snapshot::default();
        for root in &self.config.folders {
            let summary = current.scan(root, &self.config.filters, self.log)?;
            scan.summary.files = scan.summary.files.saturating_add(summary.files);
            scan.summary.errors = scan.summary.errors.saturating_add(summary.errors);
            scan.summary.skipped = scan.summary.skipped.saturating_add(summary.skipped);
        }
        // A scheduled observation must not publish a path mid-debounce just
        // because its notification arrived while the full scan was running.
        for message in receiver.try_iter().take(CAPACITY) {
            self.ingest(message)?;
        }
        if scan.summary.errors != 0 {
            if initial {
                return Err(io::Error::other("Incomplete initial watch scan"));
            }
            let event = marker("WATCH_PERIODIC_SCAN_PARTIAL", &self.roots);
            return self.persist(&scan, &[event]);
        }
        let status = if initial {
            "WATCH_INITIAL_SCAN"
        } else {
            "WATCH_PERIODIC_SCAN"
        };
        let mut events = vec![marker(status, &self.roots)];
        if initial {
            self.known = current.files;
        } else {
            self.reconcile(Path::new(""), current, &mut scan, &mut events);
        }
        self.persist(&scan, &events)
    }

    fn gap(&mut self, start: DateTime<Utc>, error: &io::Error) -> io::Result<()> {
        let end = Utc::now()
            .max(start)
            .to_rfc3339_opts(SecondsFormat::Nanos, true);
        let mut scan = Scan::new(self.roots.clone());
        scan.summary.errors = 1;
        scan.started_utc = start.to_rfc3339_opts(SecondsFormat::Nanos, true);
        let reason = error.to_string();
        let saved = self.history.record_gap(&scan, &end, &reason);
        let logged = (self.log)(
            Level::Error,
            &format!(
                "MONITORING_GAP start={} end={end} root={:?} reason={reason:?}",
                scan.started_utc, self.roots
            ),
        );
        saved.and(logged)
    }
}

fn marker(status: &'static str, roots: &str) -> Event {
    Event {
        path: roots.to_owned(),
        status,
        old_hash: None,
        new_hash: None,
        size: None,
    }
}

fn metadata_below(root: &Path, path: &Path) -> io::Result<Option<fs::Metadata>> {
    let relative = path.strip_prefix(root).map_err(io::Error::other)?;
    let mut cursor = root.to_path_buf();
    for part in relative.components() {
        cursor.push(part);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) if scanner::is_link_or_reparse(&meta) => return Ok(None),
            Ok(meta) if cursor == path => {
                #[cfg(windows)]
                if fs::canonicalize(&cursor)? != cursor {
                    // A case-only rename can leave the old spelling openable.
                    return Ok(None);
                }
                return Ok(Some(meta));
            }
            Ok(meta) if !meta.is_dir() => return Ok(None),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

fn verify_roots(roots: &[(PathBuf, Handle)]) -> io::Result<()> {
    for (root, original) in roots {
        if scanner::validate_root(root)? != *root || Handle::from_path(root)? != *original {
            return Err(io::Error::other(format!(
                "Watched root replaced: {:?}",
                root.to_string_lossy()
            )));
        }
    }
    Ok(())
}

fn relevant(message: &Message) -> bool {
    message.as_ref().map_or(true, |event| {
        event.need_rescan()
            || !matches!(event.kind, EventKind::Access(kind)
                if kind != AccessKind::Close(AccessMode::Write))
    })
}

fn event_loop(
    monitor: &mut Monitor<'_>,
    receiver: &Receiver<Message>,
    overflow: &AtomicBool,
    stop: &AtomicBool,
    roots: &[(PathBuf, Handle)],
    last_healthy: &mut DateTime<Utc>,
) -> io::Result<()> {
    let mut scheduler = Scheduler::new(monitor.config.watch.interval_seconds);
    let mut check = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        match receiver.recv_timeout(TICK.saturating_sub(check.elapsed())) {
            Ok(message) => monitor.ingest(message)?,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("Native watcher disconnected"))
            }
        }
        if check.elapsed() >= TICK {
            for message in receiver.try_iter().take(CAPACITY) {
                monitor.ingest(message)?;
            }
            if overflow.load(Ordering::Acquire) {
                return Err(io::Error::other("Native watch queue overflow"));
            }
            let checked = Utc::now();
            verify_roots(roots)?;
            monitor.flush(false)?;
            *last_healthy = checked;
            if scheduler.due() && !stop.load(Ordering::Relaxed) {
                monitor.full_scan(false, receiver)?;
                scheduler.reset();
            }
            check = Instant::now();
        }
    }
    Ok(())
}

/// Monitor the configured roots until the stop flag is set.
/// The caller must open encrypted history before starting the monitor.
///
/// # Errors
/// Returns an error if coverage is lost or history or logging fails.
pub fn run(
    config: &Config,
    history: &mut History,
    stop: &AtomicBool,
    mut log: impl FnMut(Level, &str) -> io::Result<()>,
) -> io::Result<()> {
    let roots = serde_json::to_string(&config.folders).map_err(io::Error::other)?;
    let mut monitor = Monitor {
        config,
        history,
        log: &mut log,
        roots,
        known: Files::new(),
        pending: BTreeMap::new(),
    };
    let mut last_healthy = Utc::now();
    let mut watcher = None;
    let (sender, receiver) = mpsc::sync_channel(CAPACITY);
    let accepting = Arc::new(Mutex::new(true));
    let overflow = Arc::new(AtomicBool::new(false));
    let gate = Arc::clone(&accepting);
    let lost = Arc::clone(&overflow);
    let mut roots = Vec::new();
    let mut result = (|| {
        let backend = watcher.insert(
            RecommendedWatcher::new(
                move |event| {
                    if relevant(&event) {
                        if let Ok(guard) = gate.lock() {
                            if *guard
                                && matches!(sender.try_send(event), Err(TrySendError::Full(_)))
                            {
                                lost.store(true, Ordering::Release);
                            }
                        }
                    }
                },
                notify::Config::default().with_follow_symlinks(false),
            )
            .map_err(io::Error::other)?,
        );
        for root in &config.folders {
            roots.push((root.clone(), Handle::from_path(root)?));
            if !config
                .folders
                .iter()
                .any(|parent| parent != root && root.starts_with(parent))
            {
                backend
                    .watch(root, RecursiveMode::Recursive)
                    .map_err(io::Error::other)?;
            }
        }
        verify_roots(&roots)?;
        monitor.full_scan(true, &receiver)?;
        if overflow.load(Ordering::Acquire) {
            return Err(io::Error::other("Native watch queue overflow"));
        }
        let checked = Utc::now();
        verify_roots(&roots)?;
        last_healthy = checked;
        (monitor.log)(Level::Info, "Watch ready")?;
        event_loop(
            &mut monitor,
            &receiver,
            &overflow,
            stop,
            &roots,
            &mut last_healthy,
        )
    })();
    // Seal the callback queue before dropping a backend with asynchronous teardown.
    *accepting
        .lock()
        .map_err(|_| io::Error::other("Watch callback lock failed"))? = false;
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(watcher))).is_err() {
        result = result.and(Err(io::Error::other(
            "Native watcher failed during teardown",
        )));
    }
    for message in receiver.try_iter() {
        result = result.and(monitor.ingest(message));
    }
    if overflow.load(Ordering::Acquire) {
        result = result.and(Err(io::Error::other("Native watch queue overflow")));
    }
    if result.is_ok() {
        result = verify_roots(&roots).and_then(|()| monitor.flush(true));
    }
    if let Err(error) = &result {
        monitor.gap(last_healthy, error)?;
    }
    result?;
    let scan = Scan::new(monitor.roots.clone());
    let stopped = marker("WATCH_STOPPED", &monitor.roots);
    monitor.persist(&scan, &[stopped])
}
