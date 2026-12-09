use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use svka_collect_windows::{
    ChangeKind, ConnectionEvent, DnsQueryEvent, FirewallChangeEvent, ProcessStartEvent,
    ProcessStopEvent, RowChange, Table, TableFailure, TableState, TraceEvent,
};
use svka_model::{
    BootId, EventKind, EventOperation, NetworkEvent, SCHEMA_VERSION, SchemaVersion, SourceClock,
    Timestamp,
};

pub const MONITOR_COLLECTOR_ID: &str = "C-WIN-IPHLP";

const FILETIME_UNIX_OFFSET: u64 = 116_444_736_000_000_000;

#[must_use]
pub fn timestamp(boot_id_material: &str, uptime_ms: u64, realtime_100ns: u64) -> Timestamp {
    let realtime_ns = realtime_100ns
        .checked_sub(FILETIME_UNIX_OFFSET)
        .and_then(|value| i64::try_from(value).ok())
        .and_then(|value| value.checked_mul(100));
    Timestamp {
        boot_id: BootId::derive(boot_id_material.as_bytes()),
        monotonic_ns: uptime_ms.saturating_mul(1_000_000),
        realtime_ns,
        source_clock: SourceClock::Boottime,
        clock_discontinuity: None,
    }
}

#[must_use]
pub const fn event_kind(table: Table) -> EventKind {
    match table {
        Table::Adapters | Table::InterfaceMetrics => EventKind::Link,
        Table::Routes => EventKind::Route,
        Table::Neighbors => EventKind::Neighbor,
        Table::Tcp | Table::Udp => EventKind::Socket,
        Table::FirewallRules | Table::FirewallProfiles | Table::InterfaceProfiles => {
            EventKind::FirewallRuleset
        }
        Table::Resolver | Table::Hosts => EventKind::ResolverConfig,
        Table::Proxy => EventKind::ProxyConfig,
    }
}

#[must_use]
pub const fn operation(change: ChangeKind) -> EventOperation {
    match change {
        ChangeKind::Present => EventOperation::Snapshot,
        ChangeKind::Added => EventOperation::Add,
        ChangeKind::Changed => EventOperation::Change,
        ChangeKind::Removed => EventOperation::Delete,
    }
}

#[derive(Clone, Debug)]
pub struct Sequencer {
    next: u64,
    collector_version: SchemaVersion,
}

impl Sequencer {
    #[must_use]
    pub const fn new(collector_version: SchemaVersion) -> Self {
        Self {
            next: 1,
            collector_version,
        }
    }

    fn event(
        &mut self,
        time: Timestamp,
        kind: EventKind,
        operation: Option<EventOperation>,
        payload: Map<String, Value>,
    ) -> NetworkEvent {
        let sequence = self.next;
        self.next = self.next.saturating_add(1);
        NetworkEvent {
            schema_version: SCHEMA_VERSION,
            sequence,
            collector_id: MONITOR_COLLECTOR_ID.to_owned(),
            collector_version: self.collector_version,
            time,
            kind,
            operation,
            payload,
        }
    }

    pub fn change(&mut self, time: Timestamp, change: &RowChange) -> NetworkEvent {
        let payload = match serde_json::to_value(change) {
            Ok(Value::Object(map)) => map,
            _ => Map::new(),
        };
        self.event(
            time,
            event_kind(change.table),
            Some(operation(change.change)),
            payload,
        )
    }

    pub fn trace(&mut self, time: Timestamp, event: &TraceEvent) -> NetworkEvent {
        let (kind, value) = match event {
            TraceEvent::Connection(connection) => {
                (EventKind::SocketLifecycle, serde_json::to_value(connection))
            }
            TraceEvent::DnsQuery(query) => (EventKind::Dns, serde_json::to_value(query)),
            TraceEvent::ProcessStart(start) => {
                (EventKind::ProcessExec, serde_json::to_value(start))
            }
            TraceEvent::ProcessStop(stop) => (EventKind::ProcessExit, serde_json::to_value(stop)),
            TraceEvent::FirewallChange(change) => {
                (EventKind::ConfigChange, serde_json::to_value(change))
            }
        };
        let payload = match value {
            Ok(Value::Object(map)) => map,
            _ => Map::new(),
        };
        self.event(time, kind, None, payload)
    }

    pub fn resync(
        &mut self,
        time: Timestamp,
        table: Table,
        failure: &TableFailure,
    ) -> NetworkEvent {
        let payload = match json!({
            "table": table,
            "reason": "table_read_failed",
            "source_table": failure.table,
            "error_code": failure.error_code,
        }) {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        self.event(time, EventKind::ResyncRequired, None, payload)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamProblem {
    SequenceNotIncreasing { sequence: u64, previous: u64 },
    ClockWentBack { sequence: u64 },
    Undecodable { sequence: u64, reason: String },
    OperationMismatch { sequence: u64 },
    Fold { sequence: u64, reason: String },
}

impl core::fmt::Display for StreamProblem {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SequenceNotIncreasing { sequence, previous } => write!(
                formatter,
                "event {sequence} follows event {previous} and does not increase the sequence"
            ),
            Self::ClockWentBack { sequence } => write!(
                formatter,
                "event {sequence} is earlier on the boot clock than the event before it"
            ),
            Self::Undecodable { sequence, reason } => {
                write!(
                    formatter,
                    "event {sequence} payload is not a table change: {reason}"
                )
            }
            Self::OperationMismatch { sequence } => write!(
                formatter,
                "event {sequence} operation disagrees with its payload"
            ),
            Self::Fold { sequence, reason } => write!(formatter, "event {sequence}: {reason}"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableCounts {
    pub present: u64,
    pub added: u64,
    pub changed: u64,
    pub removed: u64,
    pub resyncs: u64,
}

#[derive(Clone, Debug, Default)]
pub struct StreamFold {
    pub state: TableState,
    pub counts: BTreeMap<Table, TableCounts>,
    pub events: u64,
    pub connections: u64,
    pub dns_queries: u64,
    pub process_starts: u64,
    pub process_exits: u64,
    pub config_changes: u64,
    pub problems: Vec<StreamProblem>,
    pub problems_truncated: u64,
    previous: Option<(u64, BootId, u64)>,
}

pub const MAX_PROBLEMS: usize = 1024;

fn decode(event: &NetworkEvent) -> Result<RowChange, StreamProblem> {
    let change: RowChange =
        serde_json::from_value(Value::Object(event.payload.clone())).map_err(|error| {
            StreamProblem::Undecodable {
                sequence: event.sequence,
                reason: error.to_string(),
            }
        })?;
    if event.operation != Some(operation(change.change)) || event.kind != event_kind(change.table) {
        return Err(StreamProblem::OperationMismatch {
            sequence: event.sequence,
        });
    }
    Ok(change)
}

impl StreamFold {
    fn problem(&mut self, problem: StreamProblem) {
        if self.problems.len() < MAX_PROBLEMS {
            self.problems.push(problem);
        } else {
            self.problems_truncated = self.problems_truncated.saturating_add(1);
        }
    }

    pub fn push(&mut self, event: &NetworkEvent) {
        let result = self;
        result.events = result.events.saturating_add(1);
        if let Some((sequence, boot_id, monotonic_ns)) = result.previous {
            if event.sequence <= sequence {
                result.problem(StreamProblem::SequenceNotIncreasing {
                    sequence: event.sequence,
                    previous: sequence,
                });
            }
            if event.time.boot_id == boot_id && event.time.monotonic_ns < monotonic_ns {
                result.problem(StreamProblem::ClockWentBack {
                    sequence: event.sequence,
                });
            }
        }
        result.previous = Some((event.sequence, event.time.boot_id, event.time.monotonic_ns));
        if matches!(
            event.kind,
            EventKind::SocketLifecycle
                | EventKind::Dns
                | EventKind::ProcessExec
                | EventKind::ProcessExit
                | EventKind::ConfigChange
        ) {
            let payload = Value::Object(event.payload.clone());
            let decoded = match event.kind {
                EventKind::Dns => serde_json::from_value::<DnsQueryEvent>(payload)
                    .map(|_| &mut result.dns_queries),
                EventKind::ProcessExec => serde_json::from_value::<ProcessStartEvent>(payload)
                    .map(|_| &mut result.process_starts),
                EventKind::ProcessExit => serde_json::from_value::<ProcessStopEvent>(payload)
                    .map(|_| &mut result.process_exits),
                EventKind::ConfigChange => serde_json::from_value::<FirewallChangeEvent>(payload)
                    .map(|_| &mut result.config_changes),
                _ => serde_json::from_value::<ConnectionEvent>(payload)
                    .map(|_| &mut result.connections),
            };
            match decoded {
                Ok(counter) => *counter = counter.saturating_add(1),
                Err(error) => result.problem(StreamProblem::Undecodable {
                    sequence: event.sequence,
                    reason: error.to_string(),
                }),
            }
            return;
        }
        if event.kind == EventKind::ResyncRequired {
            if let Some(table) = event
                .payload
                .get("table")
                .and_then(|value| serde_json::from_value::<Table>(value.clone()).ok())
            {
                let counts = result.counts.entry(table).or_default();
                counts.resyncs = counts.resyncs.saturating_add(1);
            }
            return;
        }
        let change = match decode(event) {
            Ok(change) => change,
            Err(problem) => {
                result.problem(problem);
                return;
            }
        };
        if let Err(error) = result.state.apply(&change) {
            result.problem(StreamProblem::Fold {
                sequence: event.sequence,
                reason: error.to_string(),
            });
            return;
        }
        let counts = result.counts.entry(change.table).or_default();
        let counter = match change.change {
            ChangeKind::Present => &mut counts.present,
            ChangeKind::Added => &mut counts.added,
            ChangeKind::Changed => &mut counts.changed,
            ChangeKind::Removed => &mut counts.removed,
        };
        *counter = counter.saturating_add(1);
    }
}

#[must_use]
pub fn fold(events: &[NetworkEvent]) -> StreamFold {
    let mut result = StreamFold::default();
    for event in events {
        result.push(event);
    }
    result
}

#[cfg(test)]
mod tests {
    use svka_collect_windows::{baseline, diff};

    use super::*;

    fn time(ms: u64) -> Timestamp {
        timestamp("boot", ms, FILETIME_UNIX_OFFSET + ms * 10_000)
    }

    fn rows(destinations: &[&str]) -> Vec<Value> {
        destinations
            .iter()
            .map(|destination| json!({"family": "ipv4", "luid": 1, "destination": destination, "prefix_length": 24, "next_hop": "0.0.0.0"}))
            .collect()
    }

    #[test]
    fn sequenced_events_fold_back_to_the_latest_tables() {
        let first = rows(&["10.0.0.0", "10.0.1.0"]);
        let second = rows(&["10.0.1.0", "10.0.2.0"]);
        let mut sequencer = Sequencer::new(SchemaVersion::new(0, 1, 0));
        let mut events: Vec<NetworkEvent> = baseline(Table::Routes, &first)
            .iter()
            .map(|change| sequencer.change(time(10), change))
            .collect();
        events.push(sequencer.resync(
            time(15),
            Table::Tcp,
            &TableFailure {
                table: "tcp4".to_owned(),
                error_code: 122,
            },
        ));
        events.extend(
            diff(Table::Routes, &first, &second)
                .iter()
                .map(|change| sequencer.change(time(20), change)),
        );
        let text: Vec<String> = events
            .iter()
            .map(|event| serde_json::to_string(event).expect("serializes"))
            .collect();
        let parsed: Vec<NetworkEvent> = text
            .iter()
            .map(|line| serde_json::from_str(line).expect("parses"))
            .collect();
        let folded = fold(&parsed);
        assert!(folded.problems.is_empty(), "{:?}", folded.problems);
        assert_eq!(folded.events, 5);
        assert_eq!(
            folded.state.rows(Table::Routes),
            svka_collect_windows::index_rows(Table::Routes, &second)
                .into_values()
                .collect::<Vec<_>>()
        );
        let counts = &folded.counts[&Table::Routes];
        assert_eq!((counts.present, counts.added, counts.removed), (2, 1, 1));
        assert_eq!(folded.counts[&Table::Tcp].resyncs, 1);
        assert_eq!(parsed[0].sequence, 1);
        assert_eq!(parsed[0].operation, Some(EventOperation::Snapshot));
    }

    #[test]
    fn out_of_order_and_inconsistent_events_are_reported() {
        let mut sequencer = Sequencer::new(SchemaVersion::new(0, 1, 0));
        let changes = baseline(Table::Routes, &rows(&["10.0.0.0"]));
        let mut later = sequencer.change(time(50), &changes[0]);
        let mut earlier = sequencer.change(time(40), &changes[0]);
        earlier.sequence = 1;
        later.operation = Some(EventOperation::Delete);
        let folded = fold(&[later, earlier]);
        assert!(
            folded
                .problems
                .contains(&StreamProblem::OperationMismatch { sequence: 1 })
        );
        assert!(
            folded
                .problems
                .iter()
                .any(|problem| matches!(problem, StreamProblem::SequenceNotIncreasing { .. }))
        );
        assert!(
            folded
                .problems
                .contains(&StreamProblem::ClockWentBack { sequence: 1 })
        );
    }
}
