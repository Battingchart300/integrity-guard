//! Periodic reconciliation driven by monotonic time.

use std::time::{Duration, Instant};

pub(crate) struct Scheduler {
    interval: Duration,
    last_scan: Instant,
}

impl Scheduler {
    pub(crate) fn new(interval_seconds: u64) -> Self {
        Self {
            interval: Duration::from_secs(interval_seconds),
            last_scan: Instant::now(),
        }
    }

    pub(crate) fn due(&self) -> bool {
        !self.interval.is_zero() && self.last_scan.elapsed() >= self.interval
    }

    pub(crate) fn reset(&mut self) {
        self.last_scan = Instant::now();
    }
}
