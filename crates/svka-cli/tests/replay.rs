use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use svka_collect_windows::{
    Adapter, BootIdentity, Configuration, Family, FirewallAction, FirewallProfile,
    FirewallProfileKind, HostSnapshot, InterfaceMetric, InterfaceProfile, ProcessAccess,
    ProcessRecord, Route, RuleStore, TcpEndpoint, TcpState, UdpEndpoint, UnicastAddress,
    parse_firewall_rule,
};

const ETHERNET_ID: &str = "{11111111-2222-3333-4444-555555555555}";

fn address(text: &str) -> IpAddr {
    text.parse().expect("fixture address")
}

fn adapter(name: &str, id: &str, if_type: u32, addresses: &[(&str, u8)]) -> Adapter {
    Adapter {
        if_index: if_type,
        ipv6_if_index: if_type,
        luid: u64::from(if_type),
        adapter_name: id.to_owned(),
        friendly_name: name.to_owned(),
        description: name.to_owned(),
        dns_suffix: String::new(),
        if_type,
        tunnel_type: 0,
        oper_status: 1,
        mtu: 1500,
        physical_address: String::new(),
        unicast: addresses
            .iter()
            .map(|(text, prefix_length)| UnicastAddress {
                address: address(text),
                prefix_length: *prefix_length,
            })
            .collect(),
        gateways: Vec::new(),
        dns_servers: vec![address("192.168.1.1")],
        dhcpv4_server: None,
        ipv4_metric: 25,
        ipv6_metric: 25,
        transmit_link_speed: 0,
        receive_link_speed: 0,
    }
}

fn listen(local: &str, port: u16, pid: u32) -> TcpEndpoint {
    TcpEndpoint {
        family: Family::Ipv4,
        local_address: address(local),
        local_port: port,
        local_scope_id: None,
        remote_address: address("0.0.0.0"),
        remote_port: 0,
        state: TcpState::Listen,
        pid,
    }
}

fn process(pid: u32, name: &str, path: &str) -> ProcessRecord {
    ProcessRecord {
        pid,
        parent_pid: 1,
        executable_name: name.to_owned(),
        image_path: Some(path.to_owned()),
        image_path_source: None,
        creation_time_100ns: Some(1),
        user_sid: Some("S-1-5-18".to_owned()),
        app_container: Some(false),
        services: Some(Vec::new()),
        access: ProcessAccess::Full,
        access_failures: Vec::new(),
    }
}

fn fixture() -> HostSnapshot {
    let mut configuration = Configuration::default();
    configuration.proxy.user_auto_detect = true;
    let firewall = &mut configuration.firewall;
    firewall.current_profiles = 4;
    for kind in FirewallProfileKind::ALL {
        firewall.profiles.push(FirewallProfile {
            profile: kind,
            active: kind == FirewallProfileKind::Public,
            enabled: true,
            block_all_inbound: false,
            default_inbound: FirewallAction::Block,
            default_outbound: FirewallAction::Allow,
        });
    }
    firewall.interface_profiles.push(InterfaceProfile {
        adapter_id: ETHERNET_ID.to_owned(),
        network_name: "Network".to_owned(),
        profile: FirewallProfileKind::Public,
    });
    firewall.rules = vec![
        parse_firewall_rule(
            "{rule-ssh}",
            RuleStore::Local,
            r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=22|App=C:\Windows\System32\OpenSSH\sshd.exe|RA4=192.168.1.0/255.255.255.0|Name=ssh|",
        ),
        parse_firewall_rule(
            "{rule-telnet}",
            RuleStore::Local,
            "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=23|Name=telnet|",
        ),
    ];
    firewall.com_rule_count = Some(2);
    HostSnapshot {
        collector_version: "fixture".to_owned(),
        path_variables: [("SystemRoot".to_owned(), r"C:\Windows".to_owned())].into(),
        boot: BootIdentity {
            boot_id_source: "fixture".to_owned(),
            boot_id_material: "fixture-boot".to_owned(),
            uptime_ms: 60_000,
            realtime_100ns: 134_000_000_000_000_000,
        },
        adapters: vec![
            adapter("Ethernet", ETHERNET_ID, 6, &[("192.168.1.20", 24)]),
            adapter("Loopback", "{loopback}", 24, &[("127.0.0.1", 8)]),
        ],
        routes: Vec::new(),
        interface_metrics: Vec::new(),
        neighbors: Vec::new(),
        tcp: vec![
            listen("0.0.0.0", 22, 100),
            listen("0.0.0.0", 23, 101),
            listen("127.0.0.1", 5000, 102),
        ],
        udp: vec![UdpEndpoint {
            family: Family::Ipv4,
            local_address: address("0.0.0.0"),
            local_port: 5353,
            local_scope_id: None,
            pid: 103,
        }],
        processes: vec![
            process(100, "sshd.exe", r"C:\Windows\System32\OpenSSH\sshd.exe"),
            process(101, "telnetd.exe", r"C:\Tools\telnetd.exe"),
            process(102, "dev.exe", r"C:\Tools\dev.exe"),
            process(103, "mdns.exe", r"C:\Tools\mdns.exe"),
        ],
        failures: Vec::new(),
        configuration,
        elapsed_ms: 1,
    }
}

struct Workspace(PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("svka-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("temporary directory");
        Self(path)
    }

    fn write(&self, name: &str, snapshot: &HostSnapshot) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(
            &path,
            serde_json::to_string(snapshot).expect("serialize fixture"),
        )
        .expect("write fixture");
        path
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn svka(arguments: &[&str]) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_svka"))
        .args(arguments)
        .output()
        .expect("run svka");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

fn text(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

fn findings_json(snapshot: &Path, baseline: &Path) -> Value {
    let (ok, output) = svka(&[
        "findings",
        "--json",
        "--from",
        text(snapshot),
        "--baseline",
        text(baseline),
    ]);
    assert!(ok, "{output}");
    serde_json::from_str(&output).expect("findings json")
}

fn by_detection<'a>(report: &'a Value, detection: &str) -> Vec<&'a Value> {
    report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter(|finding| finding["detection_id"] == detection)
        .collect()
}

#[test]
fn replayed_snapshot_produces_expected_findings() {
    let workspace = Workspace::new("findings");
    let snapshot = workspace.write("snapshot.json", &fixture());
    let baseline = workspace.0.join("baseline.json");
    let report = findings_json(&snapshot, &baseline);
    let surface = by_detection(&report, "D-SURF-01");
    assert_eq!(surface.len(), 2, "{report:#}");
    let telnet = surface
        .iter()
        .find(|finding| {
            finding["explanation"]
                .as_str()
                .is_some_and(|text| text.contains(":23"))
        })
        .expect("telnet finding");
    assert_eq!(telnet["severity"], "high");
    assert_eq!(telnet["evidence_class"], "potential_exposure");
    let ssh = surface
        .iter()
        .find(|finding| {
            finding["explanation"]
                .as_str()
                .is_some_and(|text| text.contains(":22"))
        })
        .expect("ssh finding");
    assert_eq!(ssh["severity"], "medium");
    assert!(
        ssh["explanation"]
            .as_str()
            .is_some_and(|text| text.contains("192.168.1.0/255.255.255.0")),
        "{ssh:#}"
    );
    assert_eq!(by_detection(&report, "D-PROXY-01").len(), 1);
    assert!(by_detection(&report, "D-CFG-01").is_empty());
    assert_eq!(report["baseline"]["state"], "not_accepted");
    let all = serde_json::to_string(&report).expect("serialize");
    assert!(!all.contains(":5000"), "loopback listener reported");
    assert!(!all.contains(":5353"), "blocked listener reported");
}

#[test]
fn finding_ids_are_stable_and_explainable() {
    let workspace = Workspace::new("explain");
    let snapshot = workspace.write("snapshot.json", &fixture());
    let baseline = workspace.0.join("baseline.json");
    let first = findings_json(&snapshot, &baseline);
    let second = findings_json(&snapshot, &baseline);
    assert_eq!(first, second);
    let id = first["findings"][0]["finding_id"]
        .as_str()
        .expect("finding id")
        .to_owned();
    let (ok, output) = svka(&[
        "explain",
        &id,
        "--from",
        text(&snapshot),
        "--baseline",
        text(&baseline),
    ]);
    assert!(ok);
    assert!(output.contains(&id));
    assert!(output.contains("evidence:"));
    let (replayed, replay_output) =
        svka(&["replay", text(&snapshot), "--baseline", text(&baseline)]);
    assert!(replayed);
    assert!(replay_output.contains(&id));
    let (missing, _) = svka(&[
        "explain",
        "f-aaaaaaaaaaaaaaaaaaaaaaaaaa",
        "--from",
        text(&snapshot),
    ]);
    assert!(!missing);
}

#[test]
fn baseline_drift_is_reported_after_accept() {
    let workspace = Workspace::new("baseline");
    let before = workspace.write("before.json", &fixture());
    let baseline = workspace.0.join("baseline.json");
    let (accepted, _) = svka(&[
        "baseline",
        "accept",
        "--from",
        text(&before),
        "--baseline",
        text(&baseline),
    ]);
    assert!(accepted);
    let unchanged = findings_json(&before, &baseline);
    assert!(by_detection(&unchanged, "D-CFG-01").is_empty());
    assert_eq!(unchanged["baseline"]["state"], "compared");
    let mut altered = fixture();
    altered
        .configuration
        .firewall
        .rules
        .push(parse_firewall_rule(
            "{rule-new}",
            RuleStore::Local,
            "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|Name=remote desktop|",
        ));
    let after = workspace.write("after.json", &altered);
    let report = findings_json(&after, &baseline);
    let drift = by_detection(&report, "D-CFG-01");
    assert_eq!(drift.len(), 1, "{report:#}");
    let evidence_id = &drift[0]["evidence_ids"][0];
    let evidence = report["evidence"]
        .as_array()
        .expect("evidence array")
        .iter()
        .find(|item| &item["evidence_id"] == evidence_id)
        .expect("drift evidence");
    assert_eq!(evidence["content"]["added"][0], "{rule-new}");
    let (status_ok, status) = svka(&[
        "baseline",
        "status",
        "--from",
        text(&after),
        "--baseline",
        text(&baseline),
    ]);
    assert!(status_ok);
    assert!(status.contains("Firewall rules: 1 added"), "{status}");
}

#[test]
fn health_and_inspect_run_on_a_replayed_snapshot() {
    let workspace = Workspace::new("health");
    let snapshot = workspace.write("snapshot.json", &fixture());
    let baseline = workspace.0.join("baseline.json");
    let (healthy, health) = svka(&["health", "--from", text(&snapshot)]);
    assert!(healthy);
    assert!(health.contains("matches the firewall service"), "{health}");
    let (inspected, inspect) = svka(&[
        "inspect",
        "--from",
        text(&snapshot),
        "--baseline",
        text(&baseline),
    ]);
    assert!(inspected);
    assert!(inspect.contains("Ethernet (public)"), "{inspect}");
    assert!(inspect.contains("2 of 4 reachable"), "{inspect}");
}

#[test]
fn filtering_platform_inventory_and_its_absence_are_reported() {
    let workspace = Workspace::new("wfp");
    let mut collected = fixture();
    collected.configuration.firewall.wfp =
        svka_collect_windows::WfpState::Collected(svka_collect_windows::wfp_inventory(
            &[
                svka_collect_windows::WfpFilterRecord {
                    key: "f1".to_owned(),
                    provider: Some("decc16ca-3f33-4346-be1e-8fb4ae0f3d62".to_owned()),
                    layer: String::new(),
                    flags: 0,
                    name: String::new(),
                },
                svka_collect_windows::WfpFilterRecord {
                    key: "f2".to_owned(),
                    provider: Some("0aa1b2c3-0000-4000-8000-000000000001".to_owned()),
                    layer: String::new(),
                    flags: 0,
                    name: String::new(),
                },
                svka_collect_windows::WfpFilterRecord {
                    key: "f3".to_owned(),
                    provider: None,
                    layer: String::new(),
                    flags: 0,
                    name: String::new(),
                },
            ],
            &[svka_collect_windows::WfpProviderRecord {
                key: "0aa1b2c3-0000-4000-8000-000000000001".to_owned(),
                name: "Example VPN".to_owned(),
                service: String::new(),
            }],
        ));
    let file = workspace.write("collected.json", &collected);
    let (ok, firewall) = svka(&["firewall", "--from", text(&file)]);
    assert!(ok);
    assert!(
        firewall.contains("filtering platform: 3 filters, 1 from documented Windows providers, 1 without a provider, 1 from other providers"),
        "{firewall}"
    );
    assert!(firewall.contains("provider Example VPN"), "{firewall}");
    assert!(firewall.contains("outside its verdicts"), "{firewall}");
    let mut limited = fixture();
    limited.configuration.firewall.wfp = svka_collect_windows::WfpState::NeedsElevation;
    let file = workspace.write("limited.json", &limited);
    let (ok, health) = svka(&["health", "--from", text(&file)]);
    assert!(ok);
    assert!(
        health.contains("filtering platform filters need administrator rights"),
        "{health}"
    );
    let (ok, json) = svka(&["health", "--json", "--from", text(&file)]);
    assert!(ok);
    let value: Value = serde_json::from_str(&json).expect("health json");
    assert_eq!(
        value["firewall"]["filtering_platform"]["status"],
        "needs_elevation"
    );
}

#[test]
fn recorded_event_streams_are_checked_and_summarized() {
    use svka_collect_windows::{Table, baseline, diff, snapshot_rows};
    use svka_normalize::events::{Sequencer, timestamp};

    let workspace = Workspace::new("events");
    let mut before = fixture();
    before.tcp.push(svka_collect_windows::TcpEndpoint {
        family: Family::Ipv4,
        local_address: "10.0.0.5".parse().expect("address"),
        local_port: 50_123,
        local_scope_id: None,
        remote_address: "198.51.100.20".parse().expect("address"),
        remote_port: 443,
        state: svka_collect_windows::TcpState::Established,
        pid: 4321,
    });
    let mut after = fixture();
    after.routes.push(route("198.51.100.0", 24, "0.0.0.0", 7));
    after.tcp.clear();
    let mut sequencer = Sequencer::new(svka_model::SchemaVersion::new(0, 1, 0));
    let mut lines = Vec::new();
    for table in Table::ALL {
        for change in baseline(table, &snapshot_rows(&before, table)) {
            lines.push(sequencer.change(timestamp("boot", 5, 0), &change));
        }
    }
    for table in Table::ALL {
        let changes = diff(
            table,
            &snapshot_rows(&before, table),
            &snapshot_rows(&after, table),
        );
        for change in changes {
            lines.push(sequencer.change(timestamp("boot", 9, 0), &change));
        }
    }
    let stream: Vec<String> = lines
        .iter()
        .map(|event| serde_json::to_string(event).expect("serialize event"))
        .collect();
    let path = workspace.0.join("monitor.jsonl");
    std::fs::write(&path, stream.join("\n")).expect("write stream");
    let (ok, summary) = svka(&["events", text(&path)]);
    assert!(ok, "{summary}");
    assert!(summary.contains("stream is consistent"), "{summary}");
    let (ok, json) = svka(&["events", "--json", text(&path)]);
    assert!(ok);
    let value: Value = serde_json::from_str(&json).expect("events json");
    assert_eq!(value["tables"]["routes"]["added"], 1);
    assert_eq!(
        value["tables"]["routes"]["rows"],
        serde_json::json!(after.routes.len())
    );
    assert_eq!(value["tables"]["tcp"]["rows"], 0);
    assert_eq!(
        value["tables"]["tcp"]["removed"],
        serde_json::json!(before.tcp.len())
    );
    let connected = before
        .tcp
        .iter()
        .filter(|row| {
            !row.remote_address.is_unspecified()
                && !matches!(
                    row.state,
                    svka_collect_windows::TcpState::Listen
                        | svka_collect_windows::TcpState::Closed
                        | svka_collect_windows::TcpState::DeleteTcb
                        | svka_collect_windows::TcpState::Unknown
                )
        })
        .count();
    assert!(connected > 0);
    let (ok, flows) = svka(&["flows", "--json", text(&path)]);
    assert!(ok, "{flows}");
    let flows: Value = serde_json::from_str(&flows).expect("flows json");
    assert_eq!(flows["open"], serde_json::json!([]));
    assert_eq!(flows["closed"].as_array().map(Vec::len), Some(connected));
    assert_eq!(flows["counters"]["undecodable"], 0);
    let (ok, table) = svka(&["flows", text(&path)]);
    assert!(ok, "{table}");
    assert!(
        table.contains(&format!("0 open, {connected} closed")),
        "{table}"
    );
    let mut broken = stream.clone();
    broken.swap(0, 1);
    broken.push("not json".to_owned());
    let path = workspace.0.join("broken.jsonl");
    std::fs::write(&path, broken.join("\n")).expect("write stream");
    let (ok, summary) = svka(&["events", text(&path)]);
    assert!(!ok);
    assert!(
        summary.contains("does not increase the sequence"),
        "{summary}"
    );
    assert!(summary.contains("unreadable: line"), "{summary}");
}

#[test]
fn bad_input_is_rejected_with_usage_errors() {
    assert!(!svka(&["nonsense"]).0);
    assert!(!svka(&["explain"]).0);
    assert!(!svka(&["baseline", "drop"]).0);
    assert!(!svka(&["findings", "--from", "missing-snapshot-file.json"]).0);
}

fn route(destination: &str, prefix_length: u8, next_hop: &str, metric: u32) -> Route {
    Route {
        family: Family::Ipv4,
        if_index: 6,
        luid: 6,
        destination: address(destination),
        prefix_length,
        next_hop: address(next_hop),
        metric,
        protocol: 3,
        origin: 0,
        loopback: false,
    }
}

#[test]
fn path_is_computed_from_a_replayed_snapshot_without_the_kernel() {
    let workspace = Workspace::new("path");
    let mut snapshot = fixture();
    snapshot.routes = vec![
        route("0.0.0.0", 0, "192.168.1.1", 0),
        route("192.168.1.0", 24, "0.0.0.0", 256),
    ];
    snapshot.interface_metrics = vec![InterfaceMetric {
        family: Family::Ipv4,
        if_index: 6,
        metric: 25,
        automatic_metric: true,
        connected: true,
        forwarding_enabled: false,
        mtu: 1500,
    }];
    let file = workspace.write("snapshot.json", &snapshot);
    let (ok, output) = svka(&["path", "8.8.8.8", "--json", "--from", text(&file)]);
    assert!(ok, "{output}");
    let report: Value = serde_json::from_str(&output).expect("path json");
    assert_eq!(report["model"]["decision"], "route");
    assert_eq!(report["model"]["next_hop"], "192.168.1.1");
    assert_eq!(report["model"]["if_index"], 6);
    assert!(report["kernel"].is_null());
    let (local_ok, local) = svka(&["path", "192.168.1.9", "--from", text(&file)]);
    assert!(local_ok);
    assert!(local.contains("directly on the link"), "{local}");
    assert!(!svka(&["path", "not-an-address", "--from", text(&file)]).0);
}

#[test]
fn malformed_records_in_a_replayed_snapshot_are_rejected_and_reported() {
    let workspace = Workspace::new("normalize");
    let mut snapshot = fixture();
    snapshot.tcp.push(listen("0.0.0.0", 0, 100));
    snapshot
        .configuration
        .firewall
        .rules
        .push(parse_firewall_rule(
            "{rule-garbled}",
            RuleStore::Local,
            "v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=six|LPort=22|Name=garbled|",
        ));
    let file = workspace.write("snapshot.json", &snapshot);
    let baseline = workspace.0.join("baseline.json");
    let report = findings_json(&file, &baseline);
    let rejections = report["normalization"]["rejections"]
        .as_array()
        .expect("rejections");
    assert!(
        rejections
            .iter()
            .any(|item| item["table"] == "tcp" && item["code"] == "port_zero"),
        "{rejections:?}"
    );
    assert!(
        rejections
            .iter()
            .any(|item| item["table"] == "firewall_rules" && item["action"] == "marked_unmodeled"),
        "{rejections:?}"
    );
    let ssh = by_detection(&report, "D-SURF-01")
        .into_iter()
        .find(|finding| {
            finding["explanation"]
                .as_str()
                .is_some_and(|text| text.contains(":22"))
        })
        .expect("ssh finding");
    assert_eq!(ssh["evidence_class"], "unknown", "{ssh:#}");
    let (ok, health) = svka(&["health", "--from", text(&file)]);
    assert!(ok);
    assert!(health.contains("R-PORT"), "{health}");
}

#[test]
fn every_finding_is_backed_by_an_assertion_and_entities() {
    let workspace = Workspace::new("assertions");
    let snapshot = workspace.write("snapshot.json", &fixture());
    let baseline = workspace.0.join("baseline.json");
    let report = findings_json(&snapshot, &baseline);
    let assertions = report["assertions"].as_array().expect("assertions");
    assert!(report.get("engine_errors").is_none(), "{report:#}");
    for finding in report["findings"].as_array().expect("findings") {
        let assertion_id = &finding["provenance_chain"][0];
        let assertion = assertions
            .iter()
            .find(|item| &item["assertion_id"] == assertion_id)
            .expect("assertion for finding");
        assert_eq!(assertion["evidence_class"], finding["evidence_class"]);
        assert_eq!(assertion["subjects"], finding["affected_entities"]);
        assert!(
            !finding["affected_entities"]
                .as_array()
                .expect("entities")
                .is_empty()
        );
    }
}
