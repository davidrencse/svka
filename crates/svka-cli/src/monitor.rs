use std::fmt::Write as _;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use serde_json::{Value, json};
use svka_collect_windows::Table;
use svka_model::NetworkEvent;
use svka_normalize::events::{StreamFold, fold};
use svka_normalize::live::{self, EventSink, LiveOptions};

pub struct Options {
    pub duration: Option<Duration>,
    pub socket_poll: Duration,
}

struct LineSink<'a> {
    output: &'a mut dyn Write,
}

impl EventSink for LineSink<'_> {
    fn emit(&mut self, event: &NetworkEvent) -> Result<(), String> {
        let line = serde_json::to_string(event).map_err(|error| error.to_string())?;
        writeln!(self.output, "{line}").map_err(|error| error.to_string())
    }

    fn flush(&mut self) -> Result<(), String> {
        self.output.flush().map_err(|error| error.to_string())
    }
}

pub fn run(options: &Options) -> ExitCode {
    let (watcher, trace, limitations) = live::sources();
    for limitation in &limitations {
        eprintln!("visibility: {}", limitation.reason);
    }
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let mut sink = LineSink { output: &mut lock };
    let live_options = LiveOptions {
        duration: options.duration,
        socket_poll: options.socket_poll,
        ..LiveOptions::default()
    };
    match live::run(&live_options, watcher.as_ref(), trace.as_ref(), &mut sink) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(74)
        }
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
        "config_changes": folded.config_changes,
        "tables": tables,
        "problems": folded.problems.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "unreadable_lines": errors,
    })
}

pub fn summary(folded: &StreamFold, errors: &[String]) -> String {
    let mut output = String::new();
    let _ = writeln!(
        output,
        "{} events, {} per-process connection events, {} DNS query events, {} process starts, {} process exits, {} attributed firewall changes",
        folded.events,
        folded.connections,
        folded.dns_queries,
        folded.process_starts,
        folded.process_exits,
        folded.config_changes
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
