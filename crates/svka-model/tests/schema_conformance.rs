use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use svka_model::{
    Assertion, Attribution, AttributionMethod, BasisEvidenceClass, BootId, Confidence,
    ConfigurationSnapshot, ContentHash, ContentStatus, Counterexample, CounterexampleKind,
    Coverage, DecryptLaterRisk, DetectionCategory, Direction, EntityId, EventKind, EventOperation,
    Evidence, EvidenceClass, EvidenceId, ExposureRow, Finding, FindingStatus, FlowId, FlowKey,
    GateResult, GateStatus, Interface, InterfaceKind, IpPrefix, KnownLimitation, L4Protocol,
    LimitationReason, ModificationCapability, NetworkEntity, NetworkEvent, NetworkFlow,
    NetworkPath, ObserverRef, OperState, PathSegment, PathSubject, Platform, PolicyIr, Process,
    ProcessIdentity, RemediationProposal, RequiresAuthorization, SCHEMA_VERSION, SegmentClass,
    Severity, SourceClock, Timestamp, TraceStep, TrustEdge, Validity, VerificationBackend,
    VerificationEvidence, VerificationOutcome, VerificationProfile, VerificationResult,
    VisibilityLimitation,
};

const SCHEMA: &str = include_str!("../../../spec/schemas/core.schema.json");

fn schema() -> Value {
    serde_json::from_str(SCHEMA).expect("schema parses")
}

fn validator(definition: &str) -> jsonschema::Validator {
    let mut wrapper = schema();
    wrapper
        .as_object_mut()
        .expect("schema is an object")
        .insert("$ref".to_owned(), json!(format!("#/$defs/{definition}")));
    jsonschema::options()
        .should_validate_formats(true)
        .build(&wrapper)
        .expect("schema compiles")
}

fn assert_valid(definition: &str, value: &Value) {
    let errors: Vec<String> = validator(definition)
        .iter_errors(value)
        .map(|error| format!("{} at {}", error, error.instance_path()))
        .collect();
    assert!(
        errors.is_empty(),
        "{definition} rejected {value}: {errors:?}"
    );
}

fn assert_invalid(definition: &str, value: &Value) {
    assert!(
        !validator(definition).is_valid(value),
        "{definition} accepted {value}"
    );
}

fn conforms<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(
    definition: &str,
    item: &T,
) {
    let value = serde_json::to_value(item).expect("serializes");
    assert_valid(definition, &value);
    let back: T = serde_json::from_value(value).expect("deserializes");
    assert_eq!(&back, item, "{definition} round trip");
}

fn boot() -> BootId {
    BootId::derive(b"test boot")
}

fn at(monotonic_ns: u64) -> Timestamp {
    Timestamp {
        boot_id: boot(),
        monotonic_ns,
        realtime_ns: Some(1_796_774_399_000_000_000),
        source_clock: SourceClock::Monotonic,
        clock_discontinuity: None,
    }
}

fn identity() -> ProcessIdentity {
    ProcessIdentity {
        boot_id: boot(),
        pid: 4242,
        start_time_ticks: 133_000_000,
    }
}

fn flow_key() -> FlowKey {
    FlowKey {
        netns_id: 0,
        protocol: L4Protocol::Tcp,
        local_address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
        local_port: 51_000,
        remote_address: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        remote_port: 443,
        socket_cookie: None,
    }
}

fn object(pairs: &[(&str, Value)]) -> Map<String, Value> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), value.clone()))
        .collect()
}

fn interface() -> Interface {
    Interface {
        entity_id: EntityId::derive(b"interface|7"),
        netns_id: 0,
        ifindex: 7,
        name: "Wi-Fi".to_owned(),
        kind: InterfaceKind::Wireless,
        hw_address: Some("aa:bb:cc:dd:ee:ff".to_owned()),
        mtu: Some(1500),
        oper_state: OperState::Up,
        master_ifindex: None,
        addresses: vec!["192.168.1.20/24".parse().expect("prefix")],
    }
}

fn verification_result() -> VerificationResult {
    VerificationResult {
        property_id: "P-NO-PLAINTEXT-DNS".to_owned(),
        policy_rule_id: Some("r-1".to_owned()),
        model_id: "windows-forwarding".to_owned(),
        model_version: SCHEMA_VERSION,
        snapshot_id: Some(ContentHash::of(b"snapshot")),
        result: VerificationOutcome::Violated,
        coverage: Coverage {
            complete: false,
            unmodeled_constructs: vec!["third_party_wfp_filter".to_owned()],
            unknown_header_classes: Vec::new(),
        },
        unknown_reason: None,
        counterexamples: vec![Counterexample {
            kind: CounterexampleKind::SynthesizedHeader,
            witness: object(&[("destination_port", json!(53))]),
            failure_state: Some("delivered_plaintext".to_owned()),
            trace: vec![TraceStep {
                stage: "route".to_owned(),
                matched: Some("0.0.0.0/0".to_owned()),
                outcome: "egress 7".to_owned(),
            }],
            evidence_ids: vec![EvidenceId::derive(b"route snapshot")],
        }],
        assumption_ids: vec!["scope.a-01".to_owned().try_into().expect("assumption")],
        backend: Some(VerificationBackend::BddAtomicPredicates),
        duration_ms: 12,
    }
}

fn finding() -> Finding {
    Finding {
        schema_version: SCHEMA_VERSION,
        finding_id: Finding::derive_id("D-TLS-03", 1, &ContentHash::of(b"key")),
        detection_category: DetectionCategory::Tls,
        detection_id: "D-TLS-03".to_owned(),
        detection_version: SCHEMA_VERSION,
        affected_entities: vec![EntityId::derive(b"flow entity")],
        first_seen: at(10),
        last_seen: at(20),
        evidence_ids: vec![EvidenceId::derive(b"hello")],
        provenance_chain: Vec::new(),
        assumption_ids: Vec::new(),
        severity: Severity::Medium,
        severity_overridden_by_rule: None,
        evidence_class: EvidenceClass::Observed,
        confidence: Some(Confidence::High),
        explanation: "server selected a classical key exchange group".to_owned(),
        potential_impact: "recorded traffic could be decrypted later".to_owned(),
        known_limitations: vec![
            KnownLimitation::Text("keylog unavailable for this process".to_owned()),
            KnownLimitation::Visibility(VisibilityLimitation {
                id: "vl-1".to_owned(),
                component: "C-WIN-PKT".to_owned(),
                scope: "capture".to_owned(),
                reason: LimitationReason::NotConfigured,
                started_at: at(1),
                ended_at: None,
                dropped_count: None,
                affected_requirements: vec!["FR-CAP-01".to_owned()],
            }),
        ],
        remediation_refs: Vec::new(),
        policy_rule_ids: Vec::new(),
        related_finding_ids: Vec::new(),
        status: FindingStatus::Active,
    }
}

#[test]
fn primitive_definitions() {
    assert_valid("SchemaVersion", &json!("0.1.0"));
    assert_invalid("SchemaVersion", &json!("0.1"));
    assert_valid(
        "Hash",
        &serde_json::to_value(ContentHash::of(b"x")).expect("hash"),
    );
    assert_valid(
        "EntityId",
        &serde_json::to_value(EntityId::derive(b"x")).expect("id"),
    );
    assert_valid(
        "EvidenceId",
        &serde_json::to_value(EvidenceId::derive(b"x")).expect("id"),
    );
    assert_valid(
        "AssertionId",
        &serde_json::to_value(svka_model::AssertionId::derive(b"x")).expect("id"),
    );
    assert_valid(
        "FindingId",
        &serde_json::to_value(svka_model::FindingId::derive(b"x")).expect("id"),
    );
    assert_invalid("EntityId", &json!("v-aaaaaaaaaaaaaaaa"));
    assert_valid("AssumptionId", &json!("scope.a-01"));
    assert_valid("IpAddress", &json!("2001:db8::1"));
    assert_valid("IpAddress", &json!("10.0.0.1"));
    assert_valid(
        "IpPrefix",
        &serde_json::to_value("10.0.0.0/8".parse::<IpPrefix>().expect("prefix")).expect("prefix"),
    );
    for class in [
        EvidenceClass::Observed,
        EvidenceClass::PotentialExposure,
        EvidenceClass::FormallyVerified,
        EvidenceClass::Unknown,
    ] {
        conforms("EvidenceClass", &class);
    }
    conforms("Confidence", &Confidence::Medium);
    conforms("Severity", &Severity::Critical);
    conforms("L4Protocol", &L4Protocol::Icmpv6);
}

#[test]
fn time_definitions() {
    conforms("Timestamp", &at(5));
    conforms(
        "Validity",
        &Validity {
            from: at(5),
            to: Some(at(9)),
        },
    );
    assert_invalid(
        "Timestamp",
        &json!({"boot_id": boot().to_string(), "monotonic_ns": 1}),
    );
}

#[test]
fn network_definitions() {
    conforms("ProcessIdentity", &identity());
    conforms(
        "Process",
        &Process {
            entity_id: EntityId::derive(b"process"),
            identity: identity(),
            parent: None,
            uid: None,
            user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
            executable_path: Some("C:\\Program Files\\Mozilla Firefox\\firefox.exe".to_owned()),
            executable_hash: Some(ContentHash::of(b"firefox")),
            command_name: Some("firefox.exe".to_owned()),
            cgroup_path: None,
            container_id: None,
            netns_id: None,
            exited_at: None,
        },
    );
    conforms("Interface", &interface());
    conforms("FlowKey", &flow_key());
    let attribution = Attribution {
        candidates: vec![identity()],
        method: AttributionMethod::PlatformApi,
        evidence_class: EvidenceClass::Observed,
        unknown_reason: None,
    };
    conforms("Attribution", &attribution);
    conforms(
        "NetworkFlow",
        &NetworkFlow {
            flow_id: FlowId::derive(b"flow"),
            key: flow_key(),
            direction: Direction::Outbound,
            is_connection: Some(true),
            first_seen: at(1),
            last_seen: at(2),
            closed_at: None,
            bytes_sent: Some(1200),
            bytes_received: Some(9000),
            egress_ifindex: Some(7),
            attribution,
            server_name: Some("example.org".to_owned()),
            decrypt_later_risk: Some(DecryptLaterRisk::PostQuantumHybrid),
            content_status: Some(ContentStatus::CapturedDecrypted),
            protection_layers: vec!["tls13".to_owned()],
        },
    );
    conforms(
        "NetworkEvent",
        &NetworkEvent {
            schema_version: SCHEMA_VERSION,
            sequence: 1,
            collector_id: "C-WIN-IPHLP".to_owned(),
            collector_version: SCHEMA_VERSION,
            time: at(3),
            kind: EventKind::Socket,
            operation: Some(EventOperation::Snapshot),
            payload: object(&[("pid", json!(4242))]),
        },
    );
}

#[test]
fn topology_definitions() {
    conforms(
        "NetworkEntity",
        &NetworkEntity {
            entity_id: EntityId::derive(b"gateway"),
            kind: "gateway".to_owned(),
            identity_attributes: object(&[("address", json!("192.168.1.1"))]),
            labels: BTreeMap::from([("role".to_owned(), "default_gateway".to_owned())]),
            trust_zone_ids: Vec::new(),
            first_seen: at(1),
            last_seen: at(4),
        },
    );
    let segment = PathSegment {
        index: 0,
        entity: EntityId::derive(b"interface|7"),
        segment_class: SegmentClass::LocallyVerified,
        evidence_class: EvidenceClass::Observed,
        decision: None,
        probe_tuple: None,
    };
    conforms("PathSegment", &segment);
    conforms(
        "NetworkPath",
        &NetworkPath {
            path_id: "p-1".to_owned(),
            subject: PathSubject::Flow(flow_key()),
            segments: vec![segment],
            computed_at: at(6),
            model_divergence: Some(false),
        },
    );
    conforms(
        "TrustEdge",
        &TrustEdge {
            edge_id: "te-1".to_owned(),
            kind: "routes_via".to_owned(),
            source: EntityId::derive(b"a"),
            target: EntityId::derive(b"b"),
            evidence_class: EvidenceClass::Inferred,
            confidence: Some(Confidence::Low),
            validity: Validity {
                from: at(1),
                to: None,
            },
            assertion_ids: vec![svka_model::AssertionId::derive(b"assertion")],
            assumption_ids: Vec::new(),
            rule_id: "rule.routes_via".to_owned(),
            rule_version: SCHEMA_VERSION,
            attributes: None,
        },
    );
    conforms(
        "ExposureRow",
        &ExposureRow {
            flow_id: FlowId::derive(b"flow"),
            observer: ObserverRef::Class("O-ISP".to_owned().try_into().expect("observer")),
            position: 2,
            readable_attributes: vec!["destination_address".to_owned(), "server_name".to_owned()],
            inferable_attributes: Vec::new(),
            modification_capabilities: vec![
                ModificationCapability::Drop,
                ModificationCapability::Delay,
            ],
            covering_layers: vec!["tls13".to_owned()],
            assumption_ids: Vec::new(),
            basis_evidence_class: BasisEvidenceClass::Observed,
            unknown_attributes: Vec::new(),
            dependency_resolution: None,
            decrypt_later_risk: DecryptLaterRisk::Classical,
        },
    );
    conforms(
        "ConfigurationSnapshot",
        &ConfigurationSnapshot {
            snapshot_id: ContentHash::of(b"snapshot"),
            taken_at: at(7),
            platform: Platform::Windows,
            kernel_version: Some("10.0.26300".to_owned()),
            interfaces: vec![interface()],
            routes: vec![object(&[("prefix", json!("0.0.0.0/0"))])],
            rules: Vec::new(),
            firewall: object(&[("profile", json!("private"))]),
            xfrm: None,
            resolvers: vec![object(&[("address", json!("192.168.1.1"))])],
            proxies: Vec::new(),
            sysctl: BTreeMap::new(),
            unparsed_constructs: Vec::new(),
        },
    );
}

#[test]
fn evidence_definitions() {
    conforms(
        "Evidence",
        &Evidence {
            evidence_id: EvidenceId::derive(b"evidence"),
            evidence_class: EvidenceClass::Observed,
            producer: "C-WIN-IPHLP".to_owned(),
            producer_version: SCHEMA_VERSION,
            time: at(1),
            input_evidence_ids: Vec::new(),
            assumption_ids: Vec::new(),
            source_event_sequences: vec![1, 2],
            content: object(&[("table", json!("tcp"))]),
        },
    );
    conforms(
        "Assertion",
        &Assertion {
            assertion_id: svka_model::AssertionId::derive(b"assertion"),
            kind: "socket_owned_by".to_owned(),
            key: ContentHash::of(b"key"),
            subjects: vec![EntityId::derive(b"socket")],
            objects: vec![EntityId::derive(b"process")],
            evidence_class: EvidenceClass::Observed,
            confidence: Some(Confidence::High),
            validity: Validity {
                from: at(1),
                to: None,
            },
            evidence_ids: vec![EvidenceId::derive(b"evidence")],
            assumption_ids: Vec::new(),
            producer: "C-WIN-IPHLP".to_owned(),
            supersedes: None,
            content: None,
        },
    );
    conforms(
        "VisibilityLimitation",
        &VisibilityLimitation {
            id: "vl-2".to_owned(),
            component: "C-WIN-ETW".to_owned(),
            scope: "dns".to_owned(),
            reason: LimitationReason::EventsDropped,
            started_at: at(1),
            ended_at: Some(at(2)),
            dropped_count: Some(17),
            affected_requirements: Vec::new(),
        },
    );
    conforms("Finding", &finding());
}

#[test]
fn verification_definitions() {
    let result = verification_result();
    conforms("Counterexample", &result.counterexamples[0]);
    conforms("VerificationResult", &result);
    conforms(
        "RemediationProposal",
        &RemediationProposal {
            proposal_id: "rp-1".to_owned(),
            finding_ids: vec![finding().finding_id],
            reason: "plaintext DNS leaves the endpoint".to_owned(),
            expected_improvement: "resolver traffic becomes encrypted".to_owned(),
            affected_configuration: vec!["dns_client".to_owned()],
            side_effects: vec!["captive portals may fail".to_owned()],
            change: object(&[("enable_doh", json!(true))]),
            verification: vec![result],
            rollback: object(&[("enable_doh", json!(false))]),
            requires_authorization: RequiresAuthorization,
        },
    );
    let mut forged = serde_json::to_value(RequiresAuthorization).expect("serializes");
    assert_eq!(forged, json!(true));
    forged = json!(false);
    assert!(serde_json::from_value::<RequiresAuthorization>(forged).is_err());
}

#[test]
fn policy_and_factory_definitions() {
    let policy: PolicyIr = serde_json::from_value(json!({
        "language_version": "1.0",
        "policy_hash": ContentHash::of(b"policy").as_str(),
        "sets": {"trusted_resolvers": {"type": "ip", "elements": ["192.168.1.1"]}},
        "zones": {},
        "rules": [{
            "rule_id": "r-1",
            "policy_name": "baseline",
            "kind": "Prohibition",
            "priority": 10,
            "modes": ["observed", "modeled"],
            "payload": {"protocol": "dns"},
            "source_span": {"file": "baseline.svka", "start": 0, "end": 40}
        }]
    }))
    .expect("policy parses");
    conforms("PolicyIr", &policy);
    let evidence = VerificationEvidence {
        source_revision: "no-commits".to_owned(),
        tree_hash: blake3::hash(b"tree").to_hex().to_string(),
        dirty: true,
        toolchain: object(&[("rustc", json!("rustc 1.95.0"))]),
        host: object(&[("os", json!("windows"))]),
        config_hash: blake3::hash(b"config").to_hex().to_string(),
        profile: VerificationProfile::Quick,
        gates: vec![GateResult {
            gate_id: "G-FMT".to_owned(),
            status: GateStatus::Passed,
            command: Some("cargo fmt --all -- --check".to_owned()),
            exit_code: Some(0),
            duration_ms: Some(100),
            output_digest: Some(blake3::hash(b"").to_hex().to_string()),
            metrics: None,
        }],
        started_at: "2026-12-08T00:00:00Z".to_owned(),
        finished_at: "2026-12-08T00:00:01Z".to_owned(),
        verifier_identity: None,
    };
    conforms("VerificationEvidence", &evidence);
    assert!(evidence.all_passed());
}

#[test]
fn every_definition_is_exercised() {
    let source = include_str!("schema_conformance.rs");
    let schema = schema();
    let definitions = schema["$defs"].as_object().expect("defs");
    let missing: Vec<&String> = definitions
        .keys()
        .filter(|name| !source.contains(&format!("\"{name}\"")))
        .collect();
    assert!(missing.is_empty(), "untested definitions: {missing:?}");
}
