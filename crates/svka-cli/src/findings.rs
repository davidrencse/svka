use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use svka_analyze::surface::{Reachability, Transport};
use svka_collect_windows::{HostSnapshot, ProcessAccess, ProcessRecord};
use svka_model::{
    BootId, Confidence, ContentHash, DetectionCategory, EntityId, Evidence, EvidenceClass,
    EvidenceId, Finding, FindingStatus, KnownLimitation, SchemaVersion, Severity, SourceClock,
    Timestamp,
};
use svka_normalize::NormalizationReport;

use crate::baseline::{self, Baseline};
use crate::exposure;

pub const PRODUCER: &str = "svka-cli";

const VERSION: SchemaVersion = SchemaVersion {
    major: 0,
    minor: 1,
    patch: 0,
};

const FILETIME_UNIX_OFFSET: u64 = 116_444_736_000_000_000;

const FIREWALL_SCOPE: &str = "evaluation covers Windows Defender Firewall rules; third-party filters, IPsec policy, router port forwarding and VPN access rules are not modeled";

const PLAINTEXT_AUTHENTICATION: [(u16, &str); 7] = [
    (21, "FTP"),
    (23, "Telnet"),
    (110, "POP3"),
    (143, "IMAP"),
    (512, "rexec"),
    (513, "rlogin"),
    (514, "rsh"),
];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub observed_at: Timestamp,
    pub baseline: BaselineStatus,
    pub normalization: NormalizationReport,
    pub findings: Vec<Finding>,
    pub evidence: Vec<Evidence>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BaselineStatus {
    NotAccepted,
    Compared { accepted_realtime_ns: Option<i64> },
    Unreadable { reason: String },
}

struct Draft {
    detection_id: &'static str,
    category: DetectionCategory,
    key: String,
    entity: String,
    severity: Severity,
    evidence_class: EvidenceClass,
    confidence: Option<Confidence>,
    explanation: String,
    potential_impact: String,
    limitations: Vec<String>,
    evidence: Map<String, Value>,
}

#[must_use]
pub fn observed_at(snapshot: &HostSnapshot) -> Timestamp {
    let realtime_ns = snapshot
        .boot
        .realtime_100ns
        .checked_sub(FILETIME_UNIX_OFFSET)
        .and_then(|value| i64::try_from(value).ok())
        .and_then(|value| value.checked_mul(100));
    Timestamp {
        boot_id: BootId::derive(snapshot.boot.boot_id_material.as_bytes()),
        monotonic_ns: snapshot.boot.uptime_ms.saturating_mul(1_000_000),
        realtime_ns,
        source_clock: SourceClock::Boottime,
        clock_discontinuity: None,
    }
}

fn endpoint(address: &IpAddr, port: u16) -> String {
    match address {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        other => {
            let mut map = Map::new();
            map.insert("value".to_owned(), other);
            map
        }
    }
}

fn transport_name(transport: Transport) -> &'static str {
    match transport {
        Transport::Tcp => "tcp",
        Transport::Udp => "udp",
    }
}

fn classify(
    open: bool,
    plaintext: bool,
    unknown: usize,
) -> (EvidenceClass, Severity, Option<Confidence>, &'static str) {
    if open {
        (
            EvidenceClass::PotentialExposure,
            if plaintext {
                Severity::High
            } else {
                Severity::Medium
            },
            Some(if unknown == 0 {
                Confidence::High
            } else {
                Confidence::Medium
            }),
            "Devices on the listed networks can open connections to this program, so any weakness in it or in its authentication is reachable from them.",
        )
    } else {
        (
            EvidenceClass::Unknown,
            Severity::Low,
            None,
            "svka could not determine whether other devices can connect; the reasons are part of the explanation.",
        )
    }
}

fn surface_draft(
    item: &exposure::ListenerExposure,
    record: Option<&&ProcessRecord>,
) -> Option<Draft> {
    let listener = &item.listener;
    if listener.address.is_loopback() {
        return None;
    }
    let open: Vec<&(String, Reachability)> = item
        .verdicts
        .iter()
        .filter(|(_, verdict)| verdict.is_open())
        .collect();
    let unknown = item
        .verdicts
        .iter()
        .filter(|(_, verdict)| matches!(verdict, Reachability::Unknown { .. }))
        .count();
    if open.is_empty() && unknown == 0 {
        return None;
    }
    let program = listener
        .image_path
        .clone()
        .or_else(|| listener.executable_name.clone())
        .unwrap_or_else(|| "an unidentified program".to_owned());
    let transport = transport_name(listener.transport);
    let socket = endpoint(&listener.address, listener.port);
    let plaintext = PLAINTEXT_AUTHENTICATION
        .iter()
        .find(|(port, _)| *port == listener.port && listener.transport == Transport::Tcp)
        .map(|(_, name)| *name);
    let verdict_lines: Vec<String> = item
        .verdicts
        .iter()
        .map(|(label, verdict)| format!("{label}: {}", verdict.summary()))
        .collect();
    let mut explanation = format!(
        "{program} (pid {}) listens on {transport} {socket}. {}.",
        item.pid,
        verdict_lines.join("; ")
    );
    if let Some(name) = plaintext
        && !open.is_empty()
    {
        let _ = write!(
            explanation,
            " Port {} is the usual port for {name}, which sends credentials without encryption.",
            listener.port
        );
    }
    let (evidence_class, severity, confidence, potential_impact) =
        classify(!open.is_empty(), plaintext.is_some(), unknown);
    let mut limitations = vec![FIREWALL_SCOPE.to_owned()];
    if record.is_none_or(|record| record.access != ProcessAccess::Full) {
        limitations.push(
            "the owning process could not be fully inspected without administrator rights"
                .to_owned(),
        );
    }
    let identity = program.to_ascii_lowercase();
    let verdicts: Vec<Value> = item
        .verdicts
        .iter()
        .map(|(label, verdict)| json!({"interface": label, "reachability": verdict}))
        .collect();
    Some(Draft {
        detection_id: "D-SURF-01",
        category: DetectionCategory::AttackSurface,
        key: format!(
            "{transport}|{}|{}|{identity}",
            listener.address, listener.port
        ),
        entity: format!("socket|{transport}|{}|{}", listener.address, listener.port),
        severity,
        evidence_class,
        confidence,
        explanation,
        potential_impact: potential_impact.to_owned(),
        limitations,
        evidence: object(json!({
            "transport": transport,
            "address": listener.address,
            "port": listener.port,
            "pid": item.pid,
            "program": program,
            "services": listener.services,
            "verdicts": verdicts,
        })),
    })
}

fn surface(snapshot: &HostSnapshot) -> Vec<Draft> {
    let processes: BTreeMap<u32, &ProcessRecord> = snapshot
        .processes
        .iter()
        .map(|record| (record.pid, record))
        .collect();
    exposure::listeners(snapshot)
        .iter()
        .filter_map(|item| surface_draft(item, processes.get(&item.pid)))
        .collect()
}

fn proxy(snapshot: &HostSnapshot) -> Vec<Draft> {
    let settings = &snapshot.configuration.proxy;
    let mut drafts = Vec::new();
    if settings.user_auto_detect {
        drafts.push(Draft {
            detection_id: "D-PROXY-01",
            category: DetectionCategory::Mitm,
            key: "wpad|current_user".to_owned(),
            entity: "configuration|proxy".to_owned(),
            severity: Severity::Low,
            evidence_class: EvidenceClass::PotentialExposure,
            confidence: Some(Confidence::High),
            explanation: "Automatic proxy detection (WPAD) is on for the current user, so Windows looks for a proxy configuration file on every network the PC joins.".to_owned(),
            potential_impact: "On a network where another device answers WPAD discovery, that device can become the web proxy for programs that follow the system proxy settings and observe or redirect their traffic.".to_owned(),
            limitations: vec!["svka reads the setting; it does not observe whether a configuration file was found on the current network".to_owned()],
            evidence: object(json!({"user_auto_detect": true})),
        });
    }
    let configured = [
        ("WinHTTP proxy", &settings.winhttp_proxy),
        ("user proxy", &settings.user_proxy),
        (
            "automatic configuration script",
            &settings.user_auto_config_url,
        ),
    ];
    for (label, value) in configured {
        if value.trim().is_empty() {
            continue;
        }
        drafts.push(Draft {
            detection_id: "D-PROXY-01",
            category: DetectionCategory::Mitm,
            key: format!("proxy|{label}|{value}"),
            entity: "configuration|proxy".to_owned(),
            severity: Severity::Info,
            evidence_class: EvidenceClass::Observed,
            confidence: Some(Confidence::High),
            explanation: format!("The {label} is set to {value}. No approved proxy list is loaded, so svka cannot tell whether this proxy is expected."),
            potential_impact: "Programs that use this setting send their web traffic through the proxy, which sees unencrypted content and the names of encrypted destinations.".to_owned(),
            limitations: vec!["per-program proxy settings and environment variables are not collected".to_owned()],
            evidence: object(json!({"setting": label, "value": value})),
        });
    }
    drafts
}

fn configuration_drift(previous: &Baseline, snapshot: &HostSnapshot) -> Vec<Draft> {
    let current = baseline::capture(snapshot);
    baseline::diff(previous, &current)
        .into_iter()
        .map(|change| {
            let mut parts = Vec::new();
            for (count, word) in [
                (change.added.len(), "added"),
                (change.removed.len(), "removed"),
                (change.changed.len(), "changed"),
            ] {
                if count > 0 {
                    parts.push(format!("{count} {word}"));
                }
            }
            let label = baseline::section_label(&change.section);
            Draft {
                detection_id: "D-CFG-01",
                category: DetectionCategory::Configuration,
                key: format!("cfg|{}|{}", change.section, change.current_digest),
                entity: format!("configuration|{}", change.section),
                severity: Severity::Info,
                evidence_class: EvidenceClass::Observed,
                confidence: Some(Confidence::High),
                explanation: format!(
                    "{label} differ from the accepted baseline: {}.",
                    parts.join(", ")
                ),
                potential_impact: "A configuration change can be a routine update or software weakening network protection; review it and accept a new baseline once it is expected.".to_owned(),
                limitations: vec!["the process responsible for the change is not known; attribution needs configuration change events".to_owned()],
                evidence: object(json!({
                    "section": change.section,
                    "added": change.added,
                    "removed": change.removed,
                    "changed": change.changed,
                    "previous_digest": change.previous_digest,
                    "current_digest": change.current_digest,
                })),
            }
        })
        .collect()
}

fn finish(draft: Draft, time: &Timestamp) -> (Finding, Evidence) {
    let key = ContentHash::of(draft.key.as_bytes());
    let finding_id = Finding::derive_id(draft.detection_id, VERSION.major, &key);
    let content = Value::Object(draft.evidence.clone());
    let evidence_id = EvidenceId::derive(format!("{finding_id}\u{1f}{content}").as_bytes());
    let evidence = Evidence {
        evidence_id: evidence_id.clone(),
        evidence_class: EvidenceClass::Observed,
        producer: PRODUCER.to_owned(),
        producer_version: VERSION,
        time: *time,
        input_evidence_ids: Vec::new(),
        assumption_ids: Vec::new(),
        source_event_sequences: Vec::new(),
        content: draft.evidence,
    };
    let finding = Finding {
        schema_version: VERSION,
        finding_id,
        detection_category: draft.category,
        detection_id: draft.detection_id.to_owned(),
        detection_version: VERSION,
        affected_entities: vec![EntityId::derive(draft.entity.as_bytes())],
        first_seen: *time,
        last_seen: *time,
        evidence_ids: vec![evidence_id],
        provenance_chain: vec![format!("{PRODUCER} {}", draft.detection_id)],
        assumption_ids: Vec::new(),
        severity: draft.severity,
        severity_overridden_by_rule: None,
        evidence_class: draft.evidence_class,
        confidence: draft.confidence,
        explanation: draft.explanation,
        potential_impact: draft.potential_impact,
        known_limitations: draft
            .limitations
            .into_iter()
            .map(KnownLimitation::Text)
            .collect(),
        remediation_refs: Vec::new(),
        policy_rule_ids: Vec::new(),
        related_finding_ids: Vec::new(),
        status: FindingStatus::Active,
    };
    (finding, evidence)
}

#[must_use]
pub fn build(
    snapshot: &HostSnapshot,
    previous: Result<Option<Baseline>, String>,
    normalization: NormalizationReport,
) -> Report {
    let time = observed_at(snapshot);
    let mut drafts = surface(snapshot);
    drafts.extend(proxy(snapshot));
    let baseline = match previous {
        Ok(Some(previous)) => {
            drafts.extend(configuration_drift(&previous, snapshot));
            BaselineStatus::Compared {
                accepted_realtime_ns: previous.accepted_realtime_ns,
            }
        }
        Ok(None) => BaselineStatus::NotAccepted,
        Err(reason) => BaselineStatus::Unreadable { reason },
    };
    let mut unique: BTreeMap<String, (Finding, Evidence)> = BTreeMap::new();
    for draft in drafts {
        let (finding, evidence) = finish(draft, &time);
        unique
            .entry(finding.finding_id.as_str().to_owned())
            .or_insert((finding, evidence));
    }
    let (mut findings, evidence): (Vec<Finding>, Vec<Evidence>) = unique.into_values().unzip();
    findings.sort_by(|left, right| left.ordering_key().cmp(&right.ordering_key()));
    Report {
        observed_at: time,
        baseline,
        normalization,
        findings,
        evidence,
    }
}
