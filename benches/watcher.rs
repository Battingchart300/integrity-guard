#![allow(clippy::unwrap_used, reason = "Synthetic benchmark setup")]

use criterion::{criterion_group, criterion_main, Criterion};
use integrity_guard::{config, storage::History, watcher};
use std::{fs, sync::atomic::AtomicBool};

fn startup(c: &mut Criterion) {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("fixture");
    fs::create_dir(&root).unwrap();
    for n in 0..100 {
        fs::write(root.join(format!("{n}.txt")), [b'x'; 4096]).unwrap();
    }
    let path = work.path().join("config.json");
    fs::write(
        &path,
        br#"{"version":1,"profiles":{"default":{"folders":["fixture"]}}}"#,
    )
    .unwrap();
    let config = config::load(&path, "default").unwrap();
    let mut history = History::open_with_key(&work.path().join("history.db"), true, |_, _| {
        Ok(zeroize::Zeroizing::new([0; 32]))
    })
    .unwrap();
    let stop = AtomicBool::new(true);
    c.bench_function("watch startup and stop (100 x 4 KiB)", |b| {
        b.iter(|| watcher::run(&config, &mut history, &stop, |_, _| Ok(())).unwrap());
    });
}

criterion_group!(benches, startup);
criterion_main!(benches);
