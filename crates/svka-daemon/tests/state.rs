use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use svka_collect_windows::{Table, baseline, diff};
use svka_daemon::sink::channel;
use svka_daemon::state::{DaemonState, Level};
use svka_daemon::{BACKOFF_LIMIT, BACKOFF_START, next_backoff, parse};
use svka_ipc::{CollectorHealth, LimitationReport, Message};
use svka_model::{NetworkEvent, SchemaVersion};
use svka_normalize::events::{Sequencer, timestamp};
use svka_normalize::live::EventSink;

fn routes(rows: usize) -> Vec<Value> {
    (0..rows)
        .map(|index| {
            json!({
                "destination": format!("198.51.100.{index}"),
                "prefix_length": 32,
                "next_hop": "0.0.0.0",
                "interface_index": 1,
                "metric": 5
            })
        })
        .collect()
}

fn stream(rows: usize) -> Vec<NetworkEvent> {
    let mut sequencer = Sequencer::new(SchemaVersion::new(0, 1, 0));
    let mut events = Vec::new();
    for change in baseline(Table::Routes, &routes(rows)) {
        events.push(sequencer.change(timestamp("boot", 1, 0), &change));
    }
    for change in diff(Table::Routes, &routes(rows), &routes(rows + 1)) {
        events.push(sequencer.change(timestamp("boot", 2, 0), &change));
    }
    events
}

#[test]
fn state_tracks_connection_level_tables_and_limitations() {
    let mut state = DaemonState::default();
    assert_eq!(state.level(), Level::Degraded);
    state.connect_failed("pipe missing".to_owned());
    state.connected();
    state.collector_health(CollectorHealth {
        account: "S-1-5-80-1".to_owned(),
        limitations: vec![LimitationReport {
            source: "event_trace".to_owned(),
            reason: "needs rights".to_owned(),
        }],
        ..CollectorHealth::default()
    });
    let events = stream(3);
    state.batch(&events[..2]);
    state.batch(&events[2..]);
    assert_eq!(state.level(), Level::Normal);
    let status = state.answer("status").expect("status");
    assert_eq!(status["level"], "normal");
    assert_eq!(status["health"]["events_received"], 4);
    assert_eq!(status["health"]["batches_received"], 2);
    assert_eq!(status["health"]["connect_failures"], 1);
    assert_eq!(status["limitations"][0]["source"], "event_trace");
    assert_eq!(status["stream_problems"], 0);
    let tables = state.answer("tables").expect("tables");
    assert_eq!(tables["tables"]["routes"]["rows"], 4);
    assert_eq!(tables["tables"]["routes"]["counts"]["added"], 1);
    assert!(state.answer("flows").expect("flows")["open"].is_array());
    assert!(state.answer("delete everything").is_err());

    state.collector_health(CollectorHealth {
        events_dropped: 10,
        ..CollectorHealth::default()
    });
    assert_eq!(state.level(), Level::Shedding);
    state.disconnected("collector stopped".to_owned());
    assert_eq!(state.level(), Level::Degraded);
    state.connected();
    assert_eq!(state.level(), Level::Normal);
    state.batch(&stream(1));
    let status = state.status();
    assert_eq!(status["health"]["disconnects"], 1);
    assert_eq!(status["health"]["connections"], 2);
    assert_eq!(status["stream_problems"], 0);
    assert!(status["limitations"].as_array().is_some_and(|list| {
        list.iter()
            .any(|item| item["source"] == "collector_connection")
    }));
    assert_eq!(state.tables()["tables"]["routes"]["rows"], 2);
}

#[test]
fn a_full_queue_drops_counts_and_ends_the_connection() {
    let health = Arc::new(Mutex::new(CollectorHealth::default()));
    let (mut sink, receiver) = channel(1, Arc::clone(&health));
    let events = stream(2);
    for event in &events {
        sink.emit(event).expect("batched");
    }
    sink.flush()
        .expect("first batch fits the queue and health is skipped when full");
    sink.emit(&events[0]).expect("batched");
    let error = sink.flush().expect_err("queue is full");
    assert!(error.contains("fell behind"), "{error}");
    assert!(sink.overflowed());
    let counted = health.lock().expect("health").clone();
    assert_eq!(counted.events_sent, 3);
    assert_eq!(counted.events_dropped, 1);
    let Ok(Message::Batch { events: sent }) = receiver.recv_timeout(Duration::from_secs(1)) else {
        panic!("first batch arrives");
    };
    assert_eq!(sent.len(), 3);
    drop(receiver);
    sink.goodbye("closing".to_owned());
    assert!(sink.emit(&events[0]).is_ok());
    assert!(sink.flush().is_err());
}

#[test]
fn backoff_doubles_to_its_limit() {
    let mut delay = BACKOFF_START;
    let mut seen = vec![delay];
    for _ in 0..12 {
        delay = next_backoff(delay);
        seen.push(delay);
    }
    assert_eq!(seen[1], Duration::from_millis(500));
    assert_eq!(*seen.last().expect("delays"), BACKOFF_LIMIT);
    assert!(seen.windows(2).all(|pair| pair[1] >= pair[0]));
}

#[test]
fn arguments_parse_and_reject_unknown_flags() {
    let arguments: Vec<String> = ["console", "--seconds", "30", "--peer-sid", "S-1-5-18"]
        .iter()
        .map(ToString::to_string)
        .collect();
    let parsed = parse(&arguments).expect("parses");
    assert_eq!(parsed.command, "console");
    assert_eq!(parsed.seconds, Some(30));
    assert_eq!(parsed.sids, vec!["S-1-5-18".to_owned()]);
    assert!(
        parse(&["install".to_owned(), "--full-visibility".to_owned()])
            .is_ok_and(|parsed| parsed.full_visibility)
    );
    assert!(parse(&[]).is_err());
    assert!(parse(&["console".to_owned(), "--seconds".to_owned()]).is_err());
    assert!(parse(&["console".to_owned(), "--bogus".to_owned()]).is_err());
}

#[test]
fn the_benchmark_workload_is_a_consistent_stream_with_bounded_flows() {
    use svka_daemon::workload::{Workload, generate};
    let workload = Workload {
        concurrent: 50,
        new_per_second: 5,
        dns_per_second: 3,
        seconds: 20,
    };
    let events = generate(&workload, 7);
    assert_eq!(events, generate(&workload, 7));
    let mut state = DaemonState::default();
    state.connected();
    state.batch(&events);
    let status = state.status();
    assert_eq!(status["stream_problems"], 0, "{status}");
    assert_eq!(status["flows"]["open"], 50, "{status}");
    assert_eq!(status["flows"]["closed"], 100, "{status}");
    assert_eq!(status["flows"]["counters"]["undecodable"], 0, "{status}");
    assert_eq!(state.tables()["tables"]["tcp"]["rows"], 50);
}
