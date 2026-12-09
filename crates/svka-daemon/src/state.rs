use std::time::Instant;
use svka_analyze::tables::TableMitm;

use crate::record::FindingJournal;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use svka_collect_windows::Table;
use svka_ipc::CollectorHealth;
use svka_model::NetworkEvent;
use svka_normalize::events::StreamFold;
use svka_state::flows::{FlowLimits, FlowTracker};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Normal,
    Shedding,
    Degraded,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonHealth {
    pub collector_connected: bool,
    pub connections: u64,
    pub connect_failures: u64,
    pub disconnects: u64,
    pub last_error: Option<String>,
    pub events_received: u64,
    pub batches_received: u64,
    pub events_since_connect: u64,
    pub collector: Option<CollectorHealth>,
    pub dropped_at_connect: u64,
}

pub struct DaemonState {
    fold: StreamFold,
    flows: FlowTracker,
    mitm: TableMitm,
    journal: Option<FindingJournal>,
    journal_error: Option<String>,
    health: DaemonHealth,
    started: Instant,
}

impl Default for DaemonState {
    fn default() -> Self {
        Self::new(FlowLimits::default())
    }
}

impl DaemonState {
    #[must_use]
    pub fn new(limits: FlowLimits) -> Self {
        Self {
            fold: StreamFold::default(),
            flows: FlowTracker::new(limits),
            mitm: TableMitm::new(),
            journal: None,
            journal_error: None,
            health: DaemonHealth::default(),
            started: Instant::now(),
        }
    }

    pub fn attach_journal(&mut self, mut journal: FindingJournal) {
        let baselines = journal.load_baselines();
        self.mitm.load_baselines(baselines, journal.name_hash());
        self.journal = Some(journal);
    }

    pub fn journal_failed(&mut self, reason: String) {
        self.journal_error = Some(reason);
    }

    pub fn connected(&mut self) {
        self.health.collector_connected = true;
        self.health.connections = self.health.connections.saturating_add(1);
        self.health.events_since_connect = 0;
        self.health.dropped_at_connect = self
            .health
            .collector
            .as_ref()
            .map_or(0, |collector| collector.events_dropped);
        self.fold = StreamFold::default();
    }

    pub fn connect_failed(&mut self, reason: String) {
        self.health.connect_failures = self.health.connect_failures.saturating_add(1);
        self.health.last_error = Some(reason);
    }

    pub fn disconnected(&mut self, reason: String) {
        if self.health.collector_connected {
            self.health.disconnects = self.health.disconnects.saturating_add(1);
        }
        self.health.collector_connected = false;
        self.health.last_error = Some(reason);
    }

    pub fn batch(&mut self, events: &[NetworkEvent]) {
        self.health.batches_received = self.health.batches_received.saturating_add(1);
        for event in events {
            self.fold.push(event);
            self.flows.apply(event);
            self.mitm.apply(event);
        }
        if let Some(journal) = &mut self.journal {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| {
                    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
                });
            journal.record(&self.mitm.report(), now);
            journal.save_baselines(self.mitm.export_baselines().as_ref(), now);
        }
        let count = u64::try_from(events.len()).unwrap_or(u64::MAX);
        self.health.events_received = self.health.events_received.saturating_add(count);
        self.health.events_since_connect = self.health.events_since_connect.saturating_add(count);
    }

    pub fn collector_health(&mut self, health: CollectorHealth) {
        self.health.collector = Some(health);
    }

    #[must_use]
    pub fn level(&self) -> Level {
        if !self.health.collector_connected {
            return Level::Degraded;
        }
        let dropped_now = self
            .health
            .collector
            .as_ref()
            .map_or(0, |collector| collector.events_dropped);
        let counters = self.flows.report().counters;
        if dropped_now > self.health.dropped_at_connect
            || counters.evicted_open > 0
            || counters.evicted_closed > 0
        {
            Level::Shedding
        } else {
            Level::Normal
        }
    }

    #[must_use]
    pub fn status(&self) -> Value {
        let report = self.flows.report();
        let mut limitations: Vec<Value> = self
            .health
            .collector
            .iter()
            .flat_map(|collector| collector.limitations.iter())
            .map(|limitation| json!({"source": limitation.source, "reason": limitation.reason}))
            .collect();
        if self.health.disconnects > 0 {
            limitations.push(json!({
                "source": "collector_connection",
                "reason": format!(
                    "the collector connection dropped {} times; table state was rebuilt from a fresh baseline each time and flows that ended while disconnected stay open until their tuple is seen again",
                    self.health.disconnects
                ),
            }));
        }
        json!({
            "level": self.level(),
            "uptime_seconds": self.started.elapsed().as_secs(),
            "health": self.health,
            "limitations": limitations,
            "journal": self.journal.as_ref().map(|journal| &journal.health),
            "journal_error": self.journal_error,
            "stream_problems": self.fold.problems.len() as u64 + self.fold.problems_truncated,
            "flows": {
                "open": report.open.len(),
                "closed": report.closed.len(),
                "counters": report.counters,
            },
        })
    }

    #[must_use]
    pub fn tables(&self) -> Value {
        let tables: Map<String, Value> = Table::ALL
            .iter()
            .map(|table| {
                let counts = self.fold.counts.get(table).cloned().unwrap_or_default();
                (
                    table.name().to_owned(),
                    json!({
                        "rows": self.fold.state.rows(*table).len(),
                        "counts": counts,
                    }),
                )
            })
            .collect();
        json!({
            "events": self.fold.events,
            "connection_events": self.fold.connections,
            "dns_events": self.fold.dns_queries,
            "process_starts": self.fold.process_starts,
            "process_exits": self.fold.process_exits,
            "config_changes": self.fold.config_changes,
            "tables": tables,
            "problems": self.fold.problems.iter().map(ToString::to_string).collect::<Vec<_>>(),
        })
    }

    pub fn answer(&self, method: &str) -> Result<Value, String> {
        match method {
            "status" => Ok(self.status()),
            "tables" => Ok(self.tables()),
            "flows" => serde_json::to_value(self.flows.report()).map_err(|error| error.to_string()),
            "mitm" => serde_json::to_value(self.mitm.report()).map_err(|error| error.to_string()),
            other => Err(format!(
                "unknown method {other}; use status, tables, flows, or mitm"
            )),
        }
    }
}
