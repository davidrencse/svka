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

fn route(destination: &str, prefix_length: u8, next_hop: &str, metric: u32) -> Value {
    json!({"family": "ipv4", "if_index": 12, "luid": 99, "destination": destination, "prefix_length": prefix_length, "next_hop": next_hop, "metric": metric, "protocol": 3, "origin": 0, "loopback": false})
}

#[test]
fn s_route_change_01_split_default_routes_through_another_hop() {
    let table = [
        default_route("192.168.7.1"),
        route("192.168.7.0", 24, "0.0.0.0", 256),
    ];
    let mut hijacked = table.to_vec();
    hijacked.push(route("0.0.0.0", 1, "192.168.7.66", 1));
    hijacked.push(route("128.0.0.0", 1, "192.168.7.66", 1));
    let mut stream = Stream::new();
    stream.baseline(Table::Routes, &table);
    stream.change(Table::Routes, &table, &hijacked, 5_000);
    let report = replay(&stream).report();
    assert_eq!(report.routes.len(), 1, "{report:?}");
    let change = &report.routes[0].changes[0];
    assert_eq!(report.routes[0].class, "internet_ipv4");
    assert_eq!(change.before.next_hop.to_string(), "192.168.7.1");
    assert_eq!(change.after.next_hop.to_string(), "192.168.7.66");
}

#[test]
fn route_replacement_in_one_update_and_metric_ties_are_not_changes() {
    let table = [default_route("192.168.7.1")];
    let mut replaced = default_route("192.168.7.1");
    replaced["metric"] = json!(50);
    let mut stream = Stream::new();
    stream.baseline(Table::Routes, &table);
    stream.change(Table::Routes, &table, &[replaced], 5_000);
    let mut more = table.to_vec();
    more.push(route("10.0.0.0", 8, "192.168.7.2", 1));
    stream.change(Table::Routes, &table, &more, 5_000);
    let report = replay(&stream).report();
    assert!(report.routes.is_empty(), "{:?}", report.routes);
}

#[test]
fn a_route_change_right_after_an_adapter_appears_is_explained() {
    let table = [default_route("192.168.7.1")];
    let vpn = [
        default_route("192.168.7.1"),
        json!({"family": "ipv4", "if_index": 40, "luid": 400, "destination": "0.0.0.0", "prefix_length": 1, "next_hop": "10.8.0.1", "metric": 1, "protocol": 3, "origin": 0, "loopback": false}),
    ];
    let mut stream = Stream::new();
    stream.baseline(Table::Routes, &table);
    let mut mitm = replay(&stream);
    let mut later = Stream::new();
    later.clock_ms = stream.clock_ms + 1_000;
    later.change(
        Table::Adapters,
        &[],
        &[json!({"if_index": 40, "luid": 400, "oper_status": 1})],
        0,
    );
    later.change(Table::Routes, &table, &vpn, 2_000);
    for event in &later.events {
        mitm.apply(event);
    }
    assert!(mitm.report().routes.is_empty());
}

fn proxy(user_proxy: &str, pac: &str) -> Value {
    let mut row = json!({"user_auto_detect": false});
    if !user_proxy.is_empty() {
        row["user_proxy"] = json!(user_proxy);
    }
    if !pac.is_empty() {
        row["user_auto_config_url"] = json!(pac);
    }
    row
}

#[test]
fn d_proxy_01_a_proxy_appearing_after_the_baseline() {
    let mut stream = Stream::new();
    let clean = [proxy("", "")];
    let hijacked = [proxy("192.168.7.66:8080", "http://192.168.7.66/wpad.dat")];
    stream.baseline(Table::Proxy, &clean);
    stream.change(Table::Proxy, &clean, &hijacked, 1_000);
    stream.change(Table::Proxy, &hijacked, &clean, 1_000);
    let report = replay(&stream).report();
    assert_eq!(report.proxies.len(), 1);
    let settings: Vec<&str> = report.proxies[0]
        .changes
        .iter()
        .map(|change| change.setting.as_str())
        .collect();
    assert_eq!(settings, vec!["user_proxy", "user_auto_config_url"]);
    let mut steady = Stream::new();
    steady.baseline(Table::Proxy, &[proxy("proxy.corp.example:3128", "")]);
    assert!(replay(&steady).report().proxies.is_empty());
}

#[test]
fn findings_are_keyed_by_the_network_profile_when_it_is_known() {
    let first = [default_route("192.168.7.1")];
    let second = [default_route("192.168.7.254")];
    let mut stream = Stream::new();
    stream.baseline(
        Table::Adapters,
        &[json!({"if_index": 12, "luid": 99, "adapter_name": "{ABCD-1234}", "oper_status": 1})],
    );
    stream.baseline(
        Table::InterfaceProfiles,
        &[json!({"adapter_id": "{abcd-1234}", "network_name": "HomeNet", "profile": "private"})],
    );
    stream.baseline(Table::Routes, &first);
    stream.change(Table::Routes, &first, &second, 30_000);
    let mitm = replay(&stream);
    assert_eq!(mitm.profile_for(12), "network:HomeNet");
    assert_eq!(mitm.profile_for(13), "interface:13");
    let report = mitm.report();
    assert_eq!(report.gateway[0].profile, "network:HomeNet");
}

fn adapter_with_dns(servers: &[&str]) -> Value {
    json!({"if_index": 12, "luid": 99, "adapter_name": "{abcd}", "oper_status": 1, "dns_servers": servers})
}

fn connect(stream: &mut Stream, pid: u32, remote: &str, port: u16) {
    use svka_collect_windows::{ConnectionAction, ConnectionEvent, Family, TraceEvent};
    stream.clock_ms += 100;
    let time = timestamp("boot", stream.clock_ms, 0);
    let event = TraceEvent::Connection(ConnectionEvent {
        action: ConnectionAction::Connect,
        pid,
        family: Family::Ipv4,
        local_address: "192.168.7.20".parse().expect("address"),
        local_port: 50_000,
        remote_address: remote.parse().expect("address"),
        remote_port: port,
        observed_100ns: 0,
    });
    stream.events.push(stream.sequencer.trace(time, &event));
}

#[test]
fn s_dns_resolver_01_a_process_querying_an_unconfigured_resolver_directly() {
    let mut stream = Stream::new();
    stream.baseline(Table::Adapters, &[adapter_with_dns(&["192.168.7.1"])]);
    connect(&mut stream, 900, "192.168.7.1", 53);
    connect(&mut stream, 4242, "203.0.113.53", 53);
    connect(&mut stream, 4242, "203.0.113.53", 53);
    connect(&mut stream, 5150, "1.1.1.1", 443);
    connect(&mut stream, 5150, "203.0.113.80", 443);
    let mitm = replay(&stream);
    let report = mitm.report();
    assert_eq!(report.resolvers.len(), 2, "{:?}", report.resolvers);
    let direct = report
        .resolvers
        .iter()
        .find(|finding| finding.resolver.to_string() == "203.0.113.53")
        .expect("direct");
    assert_eq!(direct.pids.iter().copied().collect::<Vec<_>>(), vec![4242]);
    assert_eq!(direct.contacts, 2);
    assert_eq!(direct.evidence_class, "suspected");
    assert_eq!(direct.confidence, Confidence::Medium);
    let encrypted = report
        .resolvers
        .iter()
        .find(|finding| finding.resolver.to_string() == "1.1.1.1")
        .expect("doh");
    assert_eq!(
        serde_json::to_value(encrypted.transport).expect("json"),
        "doh"
    );

    let mut enforced = TableMitm::new();
    enforced
        .engine
        .resolvers
        .enforce(vec![svka_analyze::resolver::ApprovedResolver {
            address: "1.1.1.1".parse().expect("address"),
            transports: [svka_analyze::resolver::DnsTransport::Doh]
                .into_iter()
                .collect(),
        }]);
    for event in &stream.events {
        enforced.apply(event);
    }
    let report = enforced.report();
    assert_eq!(report.resolvers.len(), 2, "{:?}", report.resolvers);
    assert!(
        report
            .resolvers
            .iter()
            .all(|finding| finding.evidence_class == "confirmed_violation"
                && finding.confidence == Confidence::High)
    );
    assert!(
        report
            .resolvers
            .iter()
            .any(|finding| finding.resolver.to_string() == "192.168.7.1")
    );
}

#[test]
fn without_configured_servers_resolver_use_is_not_judged() {
    let mut stream = Stream::new();
    connect(&mut stream, 4242, "203.0.113.53", 53);
    let mitm = replay(&stream);
    assert!(mitm.report().resolvers.is_empty());
    assert_eq!(mitm.engine.resolvers.unevaluated, 1);
}

fn home(if_index: u32, next_hop: &str) -> Stream {
    let mut stream = Stream::new();
    stream.baseline(
        Table::Adapters,
        &[json!({"if_index": if_index, "luid": 99, "adapter_name": "{feed}", "oper_status": 1})],
    );
    stream.baseline(
        Table::InterfaceProfiles,
        &[json!({"adapter_id": "{feed}", "network_name": "HomeNet", "profile": "private"})],
    );
    stream.baseline(Table::Routes, &[json!({"family": "ipv4", "if_index": if_index, "luid": 99, "destination": "0.0.0.0", "prefix_length": 0, "next_hop": next_hop, "metric": 25, "protocol": 3, "origin": 0, "loopback": false})]);
    stream
}

fn hasher() -> svka_analyze::tables::NameHash {
    std::sync::Arc::new(|name: &str| format!("hmac:{}", name.len()))
}

#[test]
fn network_baselines_survive_a_restart_and_a_new_interface_index() {
    let mut first = replay(&home(12, "192.168.7.1"));
    assert!(first.export_baselines().is_none());
    first.load_baselines(
        svka_analyze::baseline::NetworkBaselines::default(),
        hasher(),
    );
    let saved = first.export_baselines().expect("baselines");
    let text = serde_json::to_string(&saved).expect("json");
    assert!(!text.contains("HomeNet"), "{text}");
    assert_eq!(saved.profiles.len(), 1);

    let mut same = TableMitm::new();
    same.load_baselines(saved.clone(), hasher());
    for event in &home(17, "192.168.7.1").events {
        same.apply(event);
    }
    assert!(
        same.report().gateway.is_empty(),
        "{:?}",
        same.report().gateway
    );

    let mut rogue = TableMitm::new();
    rogue.load_baselines(saved, hasher());
    for event in &home(17, "192.168.7.66").events {
        rogue.apply(event);
    }
    let report = rogue.report();
    assert_eq!(report.gateway.len(), 1, "{:?}", report.gateway);
    assert_eq!(report.gateway[0].profile, "network:HomeNet");

    let mut fresh = replay(&home(17, "192.168.7.66"));
    fresh.load_baselines(
        svka_analyze::baseline::NetworkBaselines::default(),
        hasher(),
    );
    assert!(fresh.report().gateway.is_empty());
}
