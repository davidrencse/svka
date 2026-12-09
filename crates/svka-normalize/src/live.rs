use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;
use svka_collect_windows::{ChangeWatcher, EventTrace, Table, baseline, diff};
use svka_model::{NetworkEvent, SchemaVersion, Timestamp};

use crate::events::{Sequencer, timestamp};

pub const NEIGHBOR_POLL: Duration = Duration::from_secs(2);
pub const RECONCILE: Duration = Duration::from_secs(30);
pub const SETTLE: Duration = Duration::from_millis(50);
pub const DEFAULT_SOCKET_POLL: Duration = Duration::from_secs(1);

pub trait EventSink {
    fn emit(&mut self, event: &NetworkEvent) -> Result<(), String>;
    fn flush(&mut self) -> Result<(), String>;
}

#[derive(Clone, Debug)]
pub struct LiveOptions {
    pub duration: Option<Duration>,
    pub socket_poll: Duration,
    pub stop: Arc<AtomicBool>,
}

impl Default for LiveOptions {
    fn default() -> Self {
        Self {
            duration: None,
            socket_poll: DEFAULT_SOCKET_POLL,
            stop: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limitation {
    pub source: &'static str,
    pub reason: String,
}

#[must_use]
pub fn collector_version() -> SchemaVersion {
    env!("CARGO_PKG_VERSION")
        .parse()
        .unwrap_or(SchemaVersion::new(0, 0, 0))
}

struct Stream<'a> {
    boot_material: String,
    sequencer: Sequencer,
    tables: BTreeMap<Table, Vec<Value>>,
    sink: &'a mut dyn EventSink,
}

impl Stream<'_> {
    fn now(&self) -> Result<Timestamp, String> {
        let (uptime_ms, realtime_100ns) =
            svka_collect_windows::clock().map_err(|error| error.to_string())?;
        Ok(timestamp(&self.boot_material, uptime_ms, realtime_100ns))
    }

    fn traced(&mut self, trace: Option<&EventTrace>) -> Result<(), String> {
        let Some(trace) = trace else {
            return Ok(());
        };
        let traced = trace.drain();
        if traced.is_empty() {
            return Ok(());
        }
        let time = self.now()?;
        for item in &traced {
            let event = self.sequencer.trace(time, item);
            self.sink.emit(&event)?;
        }
        Ok(())
    }

    fn refresh(&mut self, table: Table) -> Result<(), String> {
        let (rows, failures) =
            svka_collect_windows::read_table(table).map_err(|error| error.to_string())?;
        let time = self.now()?;
        if !failures.is_empty() {
            for failure in &failures {
                let event = self.sequencer.resync(time, table, failure);
                self.sink.emit(&event)?;
            }
            return Ok(());
        }
        let changes = match self.tables.get(&table) {
            Some(previous) => diff(table, previous, &rows),
            None => baseline(table, &rows),
        };
        for change in &changes {
            let event = self.sequencer.change(time, change);
            self.sink.emit(&event)?;
        }
        self.tables.insert(table, rows);
        Ok(())
    }
}

#[must_use]
pub fn sources() -> (Option<ChangeWatcher>, Option<EventTrace>, Vec<Limitation>) {
    let mut limitations = Vec::new();
    let watcher = match ChangeWatcher::start() {
        Ok(watcher) => Some(watcher),
        Err((stage, code)) => {
            limitations.push(Limitation {
                source: "change_notifications",
                reason: format!(
                    "change notifications unavailable ({stage} failed with Windows error {code}); every table is polled instead"
                ),
            });
            None
        }
    };
    let trace = match EventTrace::start() {
        Ok(trace) => Some(trace),
        Err(error) if error.needs_elevation => {
            limitations.push(Limitation {
                source: "event_trace",
                reason: format!(
                    "per-process connection, DNS, and process events were refused ({} failed with Windows error {}) and need administrator rights; sockets are still seen by polling",
                    error.stage, error.code
                ),
            });
            None
        }
        Err(error) => {
            limitations.push(Limitation {
                source: "event_trace",
                reason: format!(
                    "connection, DNS, and process event trace unavailable ({} failed with Windows error {}); sockets are still seen by polling",
                    error.stage, error.code
                ),
            });
            None
        }
    };
    (watcher, trace, limitations)
}

pub fn run(
    options: &LiveOptions,
    watcher: Option<&ChangeWatcher>,
    trace: Option<&EventTrace>,
    sink: &mut dyn EventSink,
) -> Result<(), String> {
    let boot = svka_collect_windows::boot_identity().map_err(|error| error.to_string())?;
    let mut stream = Stream {
        boot_material: boot.boot_id_material,
        sequencer: Sequencer::new(collector_version()),
        tables: BTreeMap::new(),
        sink,
    };
    watch(&mut stream, watcher, trace, options)
}

fn due_tables(
    watcher: Option<&ChangeWatcher>,
    wait: Duration,
    clocks: &mut [Instant; 3],
    options: &LiveOptions,
) -> BTreeSet<Table> {
    let [last_sockets, last_neighbors, last_reconcile] = clocks;
    let mut due = if let Some(watcher) = watcher {
        watcher.wait(wait, SETTLE)
    } else {
        std::thread::sleep(wait);
        BTreeSet::new()
    };
    if watcher.is_none() || last_reconcile.elapsed() >= RECONCILE {
        due.extend([Table::Adapters, Table::Routes, Table::InterfaceMetrics]);
        due.extend(Table::CONFIGURATION);
        *last_reconcile = Instant::now();
    }
    if last_sockets.elapsed() >= options.socket_poll {
        due.extend([Table::Tcp, Table::Udp]);
        *last_sockets = Instant::now();
    }
    if last_neighbors.elapsed() >= NEIGHBOR_POLL {
        due.extend([Table::Neighbors, Table::Hosts]);
        *last_neighbors = Instant::now();
    }
    due
}

fn watch(
    stream: &mut Stream<'_>,
    watcher: Option<&ChangeWatcher>,
    trace: Option<&EventTrace>,
    options: &LiveOptions,
) -> Result<(), String> {
    let started = Instant::now();
    for table in Table::ALL {
        stream.refresh(table)?;
    }
    stream.sink.flush()?;
    let mut clocks = [Instant::now(); 3];
    loop {
        let elapsed = started.elapsed();
        if options.stop.load(Ordering::Relaxed)
            || options.duration.is_some_and(|limit| elapsed >= limit)
        {
            return Ok(());
        }
        let until_sockets = options.socket_poll.saturating_sub(clocks[0].elapsed());
        let mut wait = until_sockets.min(NEIGHBOR_POLL.saturating_sub(clocks[1].elapsed()));
        if let Some(limit) = options.duration {
            wait = wait.min(limit.saturating_sub(elapsed));
        }
        let due = due_tables(watcher, wait, &mut clocks, options);
        stream.traced(trace)?;
        for table in due {
            stream.refresh(table)?;
        }
        stream.sink.flush()?;
    }
}
