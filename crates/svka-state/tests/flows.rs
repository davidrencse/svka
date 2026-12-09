use std::net::IpAddr;

use serde_json::{Value, json};
use svka_collect_windows::{
    ConnectionAction, ConnectionEvent, DnsQueryEvent, Family, ProcessStartEvent, ProcessStopEvent,
    Table, TraceEvent, baseline, diff,
};
use svka_model::{Direction, NetworkEvent, SchemaVersion};
use svka_normalize::events::{Sequencer, timestamp};
use svka_state::flows::{FlowLimits, FlowTracker, reconstruct};

struct Stream {
    sequencer: Sequencer,
    events: Vec<NetworkEvent>,
    clock: u64,
}

impl Stream {
    fn new() -> Self {
        Self {
            sequencer: Sequencer::new(SchemaVersion::new(0, 1, 0)),
            events: Vec::new(),
            clock: 0,
        }
    }

    fn trace(&mut self, event: &TraceEvent) {
        self.clock += 1;
        let time = timestamp("boot", self.clock, 0);
        self.events.push(self.sequencer.trace(time, event));
    }

    fn tcp(&mut self, before: &[Value], after: &[Value]) {
        self.clock += 1;
        let time = timestamp("boot", self.clock, 0);
        for change in diff(Table::Tcp, before, after) {
            self.events.push(self.sequencer.change(time, &change));
        }
    }

    fn tcp_baseline(&mut self, rows: &[Value]) {
        self.clock += 1;
        let time = timestamp("boot", self.clock, 0);
        for change in baseline(Table::Tcp, rows) {
            self.events.push(self.sequencer.change(time, &change));
        }
    }
}

fn address(text: &str) -> IpAddr {
    text.parse().expect("address")
}

fn connection(action: ConnectionAction, pid: u32, local_port: u16, remote: &str) -> TraceEvent {
    TraceEvent::Connection(ConnectionEvent {
        action,
        pid,
        family: Family::Ipv4,
        local_address: address("10.0.0.5"),
        local_port,
        remote_address: address(remote),
        remote_port: 443,
        observed_100ns: 0,
    })
}

fn start(pid: u32, creation: u64) -> TraceEvent {
    TraceEvent::ProcessStart(ProcessStartEvent {
        pid,
        creation_100ns: creation,
        parent_pid: 4,
        session_id: 1,
        image_name: "client.exe".to_owned(),
        observed_100ns: 0,
    })
}

fn tcp_row(local_port: u16, remote: &str, state: &str, pid: u32) -> Value {
    json!({
        "family": "ipv4",
        "local_address": "10.0.0.5",
        "local_port": local_port,
        "remote_address": remote,
        "remote_port": 443,
        "state": state,
        "pid": pid
    })
}

#[test]
fn connect_and_disconnect_make_one_closed_outbound_flow_with_identity_and_name() {
    let mut stream = Stream::new();
    stream.trace(&start(700, 9_000));
    stream.trace(&TraceEvent::DnsQuery(DnsQueryEvent {
        pid: 700,
        name: "example.test".to_owned(),
        query_type: 1,
        options: 0,
        status: 0,
        results: vec!["198.51.100.7".to_owned(), "not an address".to_owned()],
        observed_100ns: 0,
    }));
    stream.trace(&connection(
        ConnectionAction::Connect,
        700,
        50_000,
        "198.51.100.7",
    ));
    stream.trace(&connection(
        ConnectionAction::Disconnect,
        700,
        50_000,
        "198.51.100.7",
    ));
    let report = reconstruct(&stream.events, FlowLimits::default());
    assert!(report.open.is_empty());
    assert_eq!(report.closed.len(), 1);
    let flow = &report.closed[0];
    assert_eq!(flow.direction, Direction::Outbound);
    assert_eq!(flow.server_name.as_deref(), Some("example.test"));
    assert_eq!(flow.attribution.candidates.len(), 1);
    assert_eq!(flow.attribution.candidates[0].pid, 700);
    assert_eq!(flow.attribution.candidates[0].start_time_ticks, 9_000);
    assert!(flow.attribution.unknown_reason.is_none());
    assert_eq!(flow.first_seen.monotonic_ns, 3_000_000);
    assert_eq!(
        flow.closed_at.map(|time| time.monotonic_ns),
        Some(4_000_000)
    );
    assert_eq!(flow.last_seen.monotonic_ns, 4_000_000);
    assert_eq!((report.counters.opened, report.counters.closed), (1, 1));
}

#[test]
fn accept_is_inbound_and_unknown_processes_say_why() {
    let mut stream = Stream::new();
    stream.trace(&connection(
        ConnectionAction::Accept,
        900,
        8080,
        "203.0.113.9",
    ));
    let report = reconstruct(&stream.events, FlowLimits::default());
    assert_eq!(report.open.len(), 1);
    let flow = &report.open[0];
    assert_eq!(flow.direction, Direction::Inbound);
    assert!(flow.attribution.candidates.is_empty());
    assert!(
        flow.attribution
            .unknown_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("900"))
    );
    assert!(flow.server_name.is_none());
}

#[test]
fn table_rows_open_and_close_flows_without_trace_events() {
    let mut stream = Stream::new();
    let listener = json!({
        "family": "ipv4",
        "local_address": "0.0.0.0",
        "local_port": 445,
        "remote_address": "0.0.0.0",
        "remote_port": 0,
        "state": "listen",
        "pid": 4
    });
    let established = tcp_row(50_001, "198.51.100.8", "established", 321);
    stream.tcp_baseline(&[listener.clone(), established.clone()]);
    let added = tcp_row(50_002, "198.51.100.9", "syn_sent", 321);
    stream.tcp(
        &[listener.clone(), established.clone()],
        &[listener.clone(), established.clone(), added.clone()],
    );
    stream.tcp(
        &[listener.clone(), established.clone(), added.clone()],
        &[listener.clone(), added.clone()],
    );
    let report = reconstruct(&stream.events, FlowLimits::default());
    assert_eq!(report.counters.undecodable, 0);
    assert_eq!(report.closed.len(), 1);
    assert_eq!(report.closed[0].key.remote_port, 443);
    assert_eq!(report.closed[0].key.local_port, 50_001);
    assert_eq!(report.closed[0].direction, Direction::Unknown);
    assert_eq!(report.open.len(), 1);
    assert_eq!(report.open[0].key.local_port, 50_002);
}

#[test]
fn a_reused_tuple_closes_the_old_flow_and_opens_a_distinct_one() {
    let mut stream = Stream::new();
    stream.trace(&connection(
        ConnectionAction::Connect,
        10,
        50_003,
        "198.51.100.1",
    ));
    stream.trace(&connection(
        ConnectionAction::Connect,
        11,
        50_003,
        "198.51.100.1",
    ));
    let report = reconstruct(&stream.events, FlowLimits::default());
    assert_eq!(report.counters.reused_tuples, 1);
    assert_eq!(report.closed.len(), 1);
    assert_eq!(report.open.len(), 1);
    assert_ne!(report.closed[0].flow_id, report.open[0].flow_id);
    assert_eq!(report.closed[0].key, report.open[0].key);
}

#[test]
fn a_process_exit_forgets_its_identity_only_for_the_same_instance() {
    let mut stream = Stream::new();
    stream.trace(&start(55, 100));
    stream.trace(&TraceEvent::ProcessStop(ProcessStopEvent {
        pid: 55,
        creation_100ns: 99,
        exit_100ns: 200,
        exit_code: 0,
        observed_100ns: 0,
    }));
    stream.trace(&connection(
        ConnectionAction::Connect,
        55,
        50_004,
        "198.51.100.2",
    ));
    stream.trace(&TraceEvent::ProcessStop(ProcessStopEvent {
        pid: 55,
        creation_100ns: 100,
        exit_100ns: 300,
        exit_code: 0,
        observed_100ns: 0,
    }));
    stream.trace(&connection(
        ConnectionAction::Connect,
        55,
        50_005,
        "198.51.100.2",
    ));
    let report = reconstruct(&stream.events, FlowLimits::default());
    let attributed: Vec<usize> = report
        .open
        .iter()
        .map(|flow| flow.attribution.candidates.len())
        .collect();
    assert_eq!(attributed, vec![1, 0]);
}

#[test]
fn limits_evict_the_least_recent_flows_and_count_them() {
    let mut stream = Stream::new();
    for port in 0..10u16 {
        stream.trace(&connection(
            ConnectionAction::Connect,
            1,
            40_000 + port,
            "198.51.100.3",
        ));
    }
    let limits = FlowLimits {
        max_open: 4,
        max_closed: 3,
        ..FlowLimits::default()
    };
    let report = reconstruct(&stream.events, limits);
    assert_eq!(report.open.len(), 4);
    let ports: Vec<u16> = report.open.iter().map(|flow| flow.key.local_port).collect();
    assert_eq!(ports, vec![40_006, 40_007, 40_008, 40_009]);
    assert_eq!(report.counters.evicted_open, 6);
    assert_eq!(report.closed.len(), 3);
    assert_eq!(report.counters.evicted_closed, 3);
}

#[test]
fn disconnects_without_an_open_flow_are_kept_and_counted() {
    let mut stream = Stream::new();
    stream.trace(&connection(
        ConnectionAction::Disconnect,
        3,
        50_006,
        "198.51.100.4",
    ));
    let report = reconstruct(&stream.events, FlowLimits::default());
    assert_eq!(report.counters.disconnects_without_open, 1);
    assert_eq!(report.closed.len(), 1);
    assert_eq!(report.closed[0].first_seen, report.closed[0].last_seen);
}

#[test]
fn reconstruction_is_deterministic_and_incremental_matches_batch() {
    let mut stream = Stream::new();
    stream.trace(&start(700, 9_000));
    for port in 0..50u16 {
        stream.trace(&connection(
            ConnectionAction::Connect,
            700,
            41_000 + port,
            "198.51.100.5",
        ));
        if port % 3 == 0 {
            stream.trace(&connection(
                ConnectionAction::Disconnect,
                700,
                41_000 + port,
                "198.51.100.5",
            ));
        }
    }
    let first = reconstruct(&stream.events, FlowLimits::default());
    let second = reconstruct(&stream.events, FlowLimits::default());
    assert_eq!(first, second);
    let mut tracker = FlowTracker::new(FlowLimits::default());
    for event in &stream.events {
        tracker.apply(event);
    }
    assert_eq!(tracker.report(), first);
    assert_eq!(first.open.len() + first.closed.len(), 50);
    let mut ids: Vec<_> = first
        .open
        .iter()
        .chain(&first.closed)
        .map(|flow| flow.flow_id.clone())
        .collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 50);
}

#[test]
fn trace_events_that_arrive_after_the_table_join_the_same_flow() {
    let mut stream = Stream::new();
    let row = tcp_row(50_007, "198.51.100.6", "established", 77);
    stream.tcp(&[], std::slice::from_ref(&row));
    stream.trace(&connection(
        ConnectionAction::Connect,
        77,
        50_007,
        "198.51.100.6",
    ));
    stream.tcp(std::slice::from_ref(&row), &[]);
    stream.trace(&connection(
        ConnectionAction::Disconnect,
        77,
        50_007,
        "198.51.100.6",
    ));
    let report = reconstruct(&stream.events, FlowLimits::default());
    assert!(report.open.is_empty());
    assert_eq!(report.closed.len(), 1, "{report:?}");
    let flow = &report.closed[0];
    assert_eq!(flow.direction, Direction::Outbound);
    assert_eq!(flow.first_seen.monotonic_ns, 1_000_000);
    assert_eq!(
        flow.closed_at.map(|time| time.monotonic_ns),
        Some(3_000_000)
    );
    let counters = &report.counters;
    assert_eq!(
        (
            counters.reused_tuples,
            counters.directions_from_late_trace,
            counters.late_disconnects,
            counters.disconnects_without_open
        ),
        (0, 1, 1, 0)
    );
}

#[test]
fn a_connect_from_another_process_on_a_table_flow_is_a_new_flow() {
    let mut stream = Stream::new();
    let row = tcp_row(50_008, "198.51.100.6", "established", 77);
    stream.tcp(&[], std::slice::from_ref(&row));
    stream.trace(&connection(
        ConnectionAction::Connect,
        78,
        50_008,
        "198.51.100.6",
    ));
    stream.trace(&connection(
        ConnectionAction::Disconnect,
        77,
        50_008,
        "198.51.100.6",
    ));
    let report = reconstruct(&stream.events, FlowLimits::default());
    assert_eq!(report.counters.reused_tuples, 1);
    assert_eq!(report.counters.late_disconnects, 0);
    assert!(report.open.is_empty());
    let directions: Vec<Direction> = report.closed.iter().map(|flow| flow.direction).collect();
    assert_eq!(directions, vec![Direction::Unknown, Direction::Outbound]);
}
