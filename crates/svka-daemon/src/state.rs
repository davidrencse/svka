use std::collections::VecDeque;
use std::time::Instant;
use svka_analyze::tables::TableMitm;

use crate::record::FindingJournal;
use crate::worker::{FrameParser, WorkerLine};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use svka_capture::stream::StreamPacket;
use svka_capture::{CaptureStore, Packet as StoredPacket};
use svka_collect_windows::Table;
use svka_ipc::{CollectorHealth, Packet};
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

pub type CaptureOpener = Box<dyn Fn() -> Result<CaptureStore, String> + Send>;
pub type ParserFactory = Box<dyn Fn() -> Result<Box<dyn FrameParser>, String> + Send>;
pub const PARSER_RETRY_SECONDS: u64 = 60;
pub const MAX_PENDING: usize = 65_536;
pub const ETHERNET_LINK: u32 = 1;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketHealth {
    pub received: u64,
    pub parsed: u64,
    pub unparsed: u64,
    pub dropped: u64,
    pub unmatched: u64,
    pub parser_starts: u64,
    pub parser_error: Option<String>,
}

pub struct DaemonState {
    fold: StreamFold,
    flows: FlowTracker,
    mitm: TableMitm,
    journal: Option<FindingJournal>,
    journal_error: Option<String>,
    health: DaemonHealth,
    started: Instant,
    factory: Option<ParserFactory>,
    parser: Option<Box<dyn FrameParser>>,
    parser_failed_at: Option<Instant>,
    pending: VecDeque<(u64, u32, u64)>,
    sequence: u64,
    packets: PacketHealth,
    capture: Option<CaptureStore>,
    capture_state: CaptureState,
    capture_opener: Option<CaptureOpener>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub administrator: bool,
    pub sid: Option<String>,
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureState {
    pub enabled: bool,
    pub stored: u64,
    pub skipped_link_type: u64,
    pub write_failures: u64,
    pub error: Option<String>,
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
            factory: None,
            parser: None,
            parser_failed_at: None,
            pending: VecDeque::new(),
            sequence: 0,
            packets: PacketHealth::default(),
            capture: None,
            capture_state: CaptureState::default(),
            capture_opener: None,
        }
    }

    pub fn enable_capture(&mut self, opener: CaptureOpener) {
        match opener() {
            Ok(store) => self.attach_capture(store),
            Err(reason) => self.capture_failed(reason),
        }
        self.capture_opener = Some(opener);
    }

    fn purge_capture(&mut self, caller: &Caller) -> Result<Value, String> {
        if !caller.administrator {
            return Err("capture purge needs an elevated Administrator".to_owned());
        }
        let Some(store) = self.capture.take() else {
            return Err(self.capture_state.error.clone().map_or_else(
                || "the capture store is off".to_owned(),
                |error| format!("the capture store is not open: {error}"),
            ));
        };
        let removed = store.purge().map_err(|error| error.to_string());
        let reopened = self.capture_opener.as_ref().map(|opener| opener());
        match reopened {
            Some(Ok(store)) => {
                self.capture = Some(store);
                self.capture_state.error = None;
            }
            Some(Err(reason)) => self.capture_state.error = Some(reason),
            None => {}
        }
        let audit = json!({
            "action": "purge",
            "caller": caller.sid,
            "files_removed": removed.as_ref().ok(),
            "error": removed.as_ref().err(),
        });
        let audited = self
            .journal
            .as_mut()
            .map(|journal| journal.audit(unix_ms(), audit));
        let removed = removed?;
        Ok(json!({
            "files_removed": removed,
            "reopened": self.capture.is_some(),
            "journaled": matches!(audited, Some(Ok(()))),
        }))
    }

    pub fn command(&mut self, method: &str, caller: &Caller) -> Result<Value, String> {
        match method {
            "capture purge" => self.purge_capture(caller),
            other => self.answer(other),
        }
    }

    pub fn attach_capture(&mut self, store: CaptureStore) {
        self.capture = Some(store);
        self.capture_state.enabled = true;
    }

    pub fn capture_failed(&mut self, reason: String) {
        self.capture_state.enabled = true;
        self.capture_state.error = Some(reason);
    }

    fn store(&mut self, interface: u32, packets: &[Packet]) {
        let Some(store) = self.capture.as_mut() else {
            return;
        };
        for packet in packets {
            if packet.link_type != ETHERNET_LINK {
                self.capture_state.skipped_link_type =
                    self.capture_state.skipped_link_type.saturating_add(1);
                continue;
            }
            let record = StoredPacket {
                timestamp_ns: packet.wall_ns,
                interface,
                data: packet.data.clone(),
            };
            match store.append(&record) {
                Ok(()) => self.capture_state.stored = self.capture_state.stored.saturating_add(1),
                Err(error) => {
                    self.capture_state.write_failures =
                        self.capture_state.write_failures.saturating_add(1);
                    self.capture_state.error = Some(error.to_string());
                }
            }
        }
        if let Err(error) = store.flush() {
            self.capture_state.write_failures = self.capture_state.write_failures.saturating_add(1);
            self.capture_state.error = Some(error.to_string());
        }
    }

    pub fn set_parser(&mut self, factory: ParserFactory) {
        self.factory = Some(factory);
    }

    fn parser_ready(&mut self) -> bool {
        if self.parser.is_some() {
            return true;
        }
        let Some(factory) = &self.factory else {
            if self.packets.parser_error.is_none() {
                self.packets.parser_error = Some("no packet parser is configured".to_owned());
            }
            return false;
        };
        if self
            .parser_failed_at
            .is_some_and(|failed| failed.elapsed().as_secs() < PARSER_RETRY_SECONDS)
        {
            return false;
        }
        self.packets.parser_starts = self.packets.parser_starts.saturating_add(1);
        match factory() {
            Ok(parser) => {
                self.parser = Some(parser);
                self.packets.parser_error = None;
                true
            }
            Err(reason) => {
                self.parser_failed_at = Some(Instant::now());
                self.packets.parser_error = Some(reason);
                false
            }
        }
    }

    pub fn packets(&mut self, interface: u32, packets: Vec<Packet>) {
        let count = u64::try_from(packets.len()).unwrap_or(u64::MAX);
        self.packets.received = self.packets.received.saturating_add(count);
        self.store(interface, &packets);
        if !self.parser_ready() {
            self.packets.dropped = self.packets.dropped.saturating_add(count);
            return;
        }
        for packet in packets {
            if self.pending.len() >= MAX_PENDING {
                self.packets.dropped = self.packets.dropped.saturating_add(1);
                continue;
            }
            self.sequence = self.sequence.wrapping_add(1);
            let sent = self.parser.as_mut().is_some_and(|parser| {
                parser.try_send(StreamPacket {
                    timestamp_ns: self.sequence,
                    link_type: packet.link_type,
                    data: packet.data,
                })
            });
            if sent {
                self.pending
                    .push_back((self.sequence, interface, packet.at_ms));
            } else {
                self.packets.dropped = self.packets.dropped.saturating_add(1);
            }
        }
        self.drain_parser();
        self.persist();
    }

    pub fn drain_parser(&mut self) {
        let Some(parser) = self.parser.as_mut() else {
            return;
        };
        let lines = parser.poll();
        for line in lines {
            let (sequence, frame) = match line {
                WorkerLine::Frame {
                    timestamp_ns,
                    frame,
                } => (timestamp_ns, Some(frame)),
                WorkerLine::Unparsed { timestamp_ns, .. } => (timestamp_ns, None),
                WorkerLine::Done(_) | WorkerLine::Failed(_) => {
                    let reason = match line {
                        WorkerLine::Failed(reason) => reason,
                        _ => "the packet parser exited".to_owned(),
                    };
                    self.parser = None;
                    self.parser_failed_at = Some(Instant::now());
                    self.packets.parser_error = Some(reason);
                    let lost = u64::try_from(self.pending.len()).unwrap_or(u64::MAX);
                    self.packets.dropped = self.packets.dropped.saturating_add(lost);
                    self.pending.clear();
                    break;
                }
            };
            while self
                .pending
                .front()
                .is_some_and(|front| front.0 != sequence)
            {
                self.pending.pop_front();
                self.packets.unmatched = self.packets.unmatched.saturating_add(1);
            }
            let Some((_, interface, at_ms)) = self.pending.pop_front() else {
                self.packets.unmatched = self.packets.unmatched.saturating_add(1);
                continue;
            };
            match frame {
                Some(frame) => {
                    self.packets.parsed = self.packets.parsed.saturating_add(1);
                    let profile = self.mitm.profile_for(interface);
                    self.mitm
                        .engine
                        .observe_frame(interface, &profile, &frame, at_ms);
                }
                None => self.packets.unparsed = self.packets.unparsed.saturating_add(1),
            }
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
        self.drain_parser();
        self.persist();
        let count = u64::try_from(events.len()).unwrap_or(u64::MAX);
        self.health.events_received = self.health.events_received.saturating_add(count);
        self.health.events_since_connect = self.health.events_since_connect.saturating_add(count);
    }

    fn persist(&mut self) {
        if let Some(journal) = &mut self.journal {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| {
                    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
                });
            journal.record(&self.mitm.report(), now);
            journal.save_baselines(self.mitm.export_baselines().as_ref(), now);
        }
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
            "packets": self.packets,
            "capture": {
                "state": self.capture_state,
                "store": self.capture.as_ref().map(|store| &store.health),
            },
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
            "capture" => Ok(json!({
                "state": self.capture_state,
                "store": self.capture.as_ref().map(|store| &store.health),
                "segments": self.capture.as_ref().map(CaptureStore::segments).unwrap_or_default(),
            })),
            other => Err(format!(
                "unknown method {other}; use status, tables, flows, mitm, or capture"
            )),
        }
    }
}
