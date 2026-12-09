use serde_json::{Value, json};
use svka_analyze::arp::Confidence;
use svka_analyze::tables::TableMitm;
use svka_collect_windows::{Table, baseline, diff};
use svka_model::{NetworkEvent, SchemaVersion};
use svka_normalize::events::{Sequencer, timestamp};

struct Stream {
    sequencer: Sequencer,
    events: Vec<NetworkEvent>,
    clock_ms: u64,
}

impl Stream {
    fn new() -> Self {
        Self {
            sequencer: Sequencer::new(SchemaVersion::new(0, 1, 0)),
            events: Vec::new(),
            clock_ms: 0,
        }
    }

    fn baseline(&mut self, table: Table, rows: &[Value]) {
        self.clock_ms += 1_000;
        let time = timestamp("boot", self.clock_ms, 0);
        for change in baseline(table, rows) {
            self.events.push(self.sequencer.change(time, &change));
        }
    }

    fn change(&mut self, table: Table, before: &[Value], after: &[Value], advance_ms: u64) {
        self.clock_ms += advance_ms;
        let time = timestamp("boot", self.clock_ms, 0);
        for change in diff(table, before, after) {
            self.events.push(self.sequencer.change(time, &change));
        }
    }
}

fn neighbor(address: &str, mac: &str) -> Value {
    json!({"family": "ipv4", "if_index": 12, "address": address, "physical_address": mac, "state": "reachable", "is_router": false})
}

fn default_route(next_hop: &str) -> Value {
    json!({"family": "ipv4", "if_index": 12, "luid": 99, "destination": "0.0.0.0", "prefix_length": 0, "next_hop": next_hop, "metric": 25, "protocol": 3, "origin": 0, "loopback": false})
}

fn replay(stream: &Stream) -> TableMitm {
    let mut mitm = TableMitm::new();
    for event in &stream.events {
        mitm.apply(event);
    }
    mitm
}

#[test]
fn a_steady_table_raises_nothing() {
    let mut stream = Stream::new();
    stream.baseline(Table::Routes, &[default_route("192.168.7.1")]);
    stream.baseline(
        Table::Neighbors,
        &[
            neighbor("192.168.7.1", "02-00-00-00-00-01"),
            neighbor("192.168.7.9", "02-00-00-00-00-09"),
        ],
    );
    let mitm = replay(&stream);
    assert!(mitm.report().is_empty(), "{:?}", mitm.report());
    assert_eq!(mitm.ignored_rows, 0);
}

#[test]
fn the_gateway_neighbor_entry_switching_to_another_mac_is_reported() {
    let mut stream = Stream::new();
    let real = [neighbor("192.168.7.1", "02-00-00-00-00-01")];
    let poisoned = [neighbor("192.168.7.1", "02-00-00-00-00-66")];
    stream.baseline(Table::Neighbors, &real);
    stream.baseline(Table::Routes, &[default_route("192.168.7.1")]);
    stream.change(Table::Neighbors, &real, &poisoned, 2_000);
    stream.change(Table::Neighbors, &poisoned, &real, 2_000);
    let report = replay(&stream).report();
    assert_eq!(report.arp.len(), 1);
    assert_eq!(report.arp[0].ip.to_string(), "192.168.7.1");
    assert_eq!(report.arp[0].confidence, Confidence::Medium);
    assert_eq!(report.gateway.len(), 1);
    assert!(
        report.gateway[0].confidence >= Confidence::Medium,
        "{:?}",
        report.gateway
    );
}

#[test]
fn an_expired_entry_replaced_by_a_redundancy_mac_stays_low() {
    let mut stream = Stream::new();
    let real = [neighbor("192.168.7.1", "02-00-00-00-00-01")];
    let virtual_router = [neighbor("192.168.7.1", "00-00-5E-00-01-07")];
    stream.baseline(Table::Routes, &[default_route("192.168.7.1")]);
    stream.baseline(Table::Neighbors, &real);
    stream.change(Table::Neighbors, &real, &[], 60_000);
    stream.change(Table::Neighbors, &[], &virtual_router, 1_000);
    let report = replay(&stream).report();
    assert_eq!(report.arp.len(), 1);
    assert!(report.arp[0].benign_check);
    assert_eq!(report.arp[0].confidence, Confidence::Low);
}

fn adapter(oper_status: i32) -> Value {
    json!({"if_index": 12, "luid": 99, "oper_status": oper_status})
}

#[test]
fn a_new_default_gateway_after_the_link_went_down_is_not_a_silent_change() {
    let first = [default_route("192.168.7.1")];
    let second = [default_route("192.168.7.254")];
    let mut stream = Stream::new();
    stream.baseline(Table::Routes, &first);
    let mut mitm = replay(&stream);
    let mut link = Stream::new();
    link.clock_ms = stream.clock_ms;
    link.baseline(Table::Adapters, &[adapter(2)]);
    link.change(Table::Routes, &first, &second, 1_000);
    for event in &link.events {
        mitm.apply(event);
    }
    let report = mitm.report();
    assert!(
        report.gateway.iter().all(|finding| !finding
            .indicators
            .contains(&svka_analyze::gateway::Indicator::G2)),
        "{:?}",
        report.gateway
    );
    let mut silent = Stream::new();
    silent.baseline(Table::Routes, &first);
    silent.change(Table::Routes, &first, &second, 1_000);
    let report = replay(&silent).report();
    assert!(
        report.gateway[0]
            .indicators
            .contains(&svka_analyze::gateway::Indicator::G2)
    );
}
