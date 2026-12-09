use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use svka_collect_windows::{ChangeWatcher, EventTrace, Table, baseline, diff};
use svka_model::{NetworkEvent, SchemaVersion, Timestamp};
use svka_normalize::events::{Sequencer, StreamFold, fold, timestamp};

const NEIGHBOR_POLL: Duration = Duration::from_secs(2);
const RECONCILE: Duration = Duration::from_secs(30);
const SETTLE: Duration = Duration::from_millis(50);

pub struct Options {
    pub duration: Option<Duration>,
    pub socket_poll: Duration,
}

struct Stream<'a> {
    boot_material: String,
    sequencer: Sequencer,
    tables: BTreeMap<Table, Vec<Value>>,
    output: &'a mut dyn Write,
}

impl Stream<'_> {
    fn now(&self) -> Result<Timestamp, String> {
        let (uptime_ms, realtime_100ns) =
            svka_collect_windows::clock().map_err(|error| error.to_string())?;
        Ok(timestamp(&self.boot_material, uptime_ms, realtime_100ns))
    }

    fn write(&mut self, event: &NetworkEvent) -> Result<(), String> {
        let line = serde_json::to_string(event).map_err(|error| error.to_string())?;
        writeln!(self.output, "{line}").map_err(|error| error.to_string())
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
            self.write(&event)?;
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
                self.write(&event)?;
            }
            return Ok(());
        }
        let changes = match self.tables.get(&table) {
            Some(previous) => diff(table, previous, &rows),
            None => baseline(table, &rows),
        };
        for change in &changes {
            let event = self.sequencer.change(time, change);
            self.write(&event)?;
        }
        self.tables.insert(table, rows);
        Ok(())
    }
}

fn collector_version() -> SchemaVersion {
    env!("CARGO_PKG_VERSION")
        .parse()
        .unwrap_or(SchemaVersion::new(0, 0, 0))
}

pub fn run(options: &Options) -> ExitCode {
    let boot = match svka_collect_windows::boot_identity() {
        Ok(boot) => boot,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(69);
        }
    };
    let watcher = match ChangeWatcher::start() {
        Ok(watcher) => Some(watcher),
        Err((stage, code)) => {
            eprintln!(
                "visibility: change notifications unavailable ({stage} failed with Windows error {code}); every table is polled instead"
            );
            None
        }
    };
    let trace = match EventTrace::start() {
        Ok(trace) => Some(trace),
        Err(error) if error.needs_elevation => {
            eprintln!(
                "visibility: per-process connection, DNS, and process events need administrator rights; sockets are still seen by polling"
            );
            None
        }
        Err(error) => {
            eprintln!(
                "visibility: connection, DNS, and process event trace unavailable ({} failed with Windows error {}); sockets are still seen by polling",
                error.stage, error.code
            );
            None
        }
    };
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let mut stream = Stream {
        boot_material: boot.boot_id_material,
        sequencer: Sequencer::new(collector_version()),
        tables: BTreeMap::new(),
        output: &mut lock,
    };
    match watch(&mut stream, watcher.as_ref(), trace.as_ref(), options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(74)
        }
    }
}

fn watch(
    stream: &mut Stream<'_>,
    watcher: Option<&ChangeWatcher>,
    trace: Option<&EventTrace>,
    options: &Options,
) -> Result<(), String> {
    let started = Instant::now();
    for table in Table::ALL {
        stream.refresh(table)?;
    }
    stream.output.flush().map_err(|error| error.to_string())?;
    let mut last_sockets = Instant::now();
    let mut last_neighbors = Instant::now();
    let mut last_reconcile = Instant::now();
    loop {
        let elapsed = started.elapsed();
        if options.duration.is_some_and(|limit| elapsed >= limit) {
            return Ok(());
        }
        let until_sockets = options.socket_poll.saturating_sub(last_sockets.elapsed());
        let mut wait = until_sockets.min(NEIGHBOR_POLL.saturating_sub(last_neighbors.elapsed()));
        if let Some(limit) = options.duration {
            wait = wait.min(limit.saturating_sub(elapsed));
        }
        let mut due = if let Some(watcher) = watcher {
            watcher.wait(wait, SETTLE)
        } else {
            std::thread::sleep(wait);
            std::collections::BTreeSet::new()
        };
        if watcher.is_none() || last_reconcile.elapsed() >= RECONCILE {
            due.extend([Table::Adapters, Table::Routes, Table::InterfaceMetrics]);
            due.extend(Table::CONFIGURATION);
            last_reconcile = Instant::now();
        }
        if last_sockets.elapsed() >= options.socket_poll {
            due.extend([Table::Tcp, Table::Udp]);
            last_sockets = Instant::now();
        }
        if last_neighbors.elapsed() >= NEIGHBOR_POLL {
            due.extend([Table::Neighbors, Table::Hosts]);
            last_neighbors = Instant::now();
        }
        stream.traced(trace)?;
        for table in due {
            stream.refresh(table)?;
        }
        stream.output.flush().map_err(|error| error.to_string())?;
    }
}

pub fn read_events(path: &Path) -> Result<(Vec<NetworkEvent>, Vec<String>), String> {
    let text =
        std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut events = Vec::new();
    let mut errors = Vec::new();
    for (number, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<NetworkEvent>(line) {
            Ok(event) => events.push(event),
            Err(error) => errors.push(format!("line {}: {error}", number + 1)),
        }
    }
    Ok((events, errors))
}

pub fn summary_json(folded: &StreamFold, errors: &[String]) -> Value {
    let tables: serde_json::Map<String, Value> = Table::ALL
        .iter()
        .map(|table| {
            let counts = folded.counts.get(table).cloned().unwrap_or_default();
            (
                table.name().to_owned(),
                json!({
                    "rows": folded.state.rows(*table).len(),
                    "present": counts.present,
                    "added": counts.added,
                    "changed": counts.changed,
                    "removed": counts.removed,
                    "resyncs": counts.resyncs,
                }),
            )
        })
        .collect();
    json!({
        "events": folded.events,
        "connection_events": folded.connections,
        "dns_events": folded.dns_queries,
        "process_starts": folded.process_starts,
        "process_exits": folded.process_exits,
        "tables": tables,
        "problems": folded.problems.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "unreadable_lines": errors,
    })
}

pub fn summary(folded: &StreamFold, errors: &[String]) -> String {
    let mut output = String::new();
    let _ = writeln!(
        output,
        "{} events, {} per-process connection events, {} DNS query events, {} process starts, {} process exits",
        folded.events,
        folded.connections,
        folded.dns_queries,
        folded.process_starts,
        folded.process_exits
    );
    let rows: Vec<Vec<String>> = Table::ALL
        .iter()
        .map(|table| {
            let counts = folded.counts.get(table).cloned().unwrap_or_default();
            vec![
                table.name().to_owned(),
                folded.state.rows(*table).len().to_string(),
                counts.present.to_string(),
                counts.added.to_string(),
                counts.changed.to_string(),
                counts.removed.to_string(),
                counts.resyncs.to_string(),
            ]
        })
        .collect();
    output.push_str(&crate::render::table(
        &[
            "table",
            "rows at end",
            "initial",
            "added",
            "changed",
            "removed",
            "resyncs",
        ],
        &rows,
    ));
    for problem in &folded.problems {
        let _ = writeln!(output, "problem: {problem}");
    }
    for error in errors {
        let _ = writeln!(output, "unreadable: {error}");
    }
    if folded.problems.is_empty() && errors.is_empty() {
        output.push_str(
            "stream is consistent: sequence and clock increase and every change applies\n",
        );
    }
    output
}

pub fn events_command(path: &Path, json: bool) -> ExitCode {
    let (events, errors) = match read_events(path) {
        Ok(result) => result,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(66);
        }
    };
    let folded = fold(&events);
    if json {
        let printed = crate::emit_json(&summary_json(&folded, &errors));
        if printed != ExitCode::SUCCESS {
            return printed;
        }
    } else {
        print!("{}", summary(&folded, &errors));
    }
    if folded.problems.is_empty() && errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(65)
    }
}
