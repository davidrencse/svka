use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::classes::{Confidence, EvidenceClass, Severity};
use crate::ids::{
    AssertionId, AssumptionId, ContentHash, EntityId, EvidenceId, FindingId, SchemaVersion,
};
use crate::time::{Timestamp, Validity};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub evidence_id: EvidenceId,
    pub evidence_class: EvidenceClass,
    pub producer: String,
    pub producer_version: SchemaVersion,
    pub time: Timestamp,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_evidence_ids: Vec<EvidenceId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumption_ids: Vec<AssumptionId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_event_sequences: Vec<u64>,
    pub content: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    pub assertion_id: AssertionId,
    pub kind: String,
    pub key: ContentHash,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subjects: Vec<EntityId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objects: Vec<EntityId>,
    pub evidence_class: EvidenceClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    pub validity: Validity,
    pub evidence_ids: Vec<EvidenceId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumption_ids: Vec<AssumptionId>,
    pub producer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<AssertionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<Map<String, Value>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitationReason {
    PermissionDenied,
    UnsupportedKernel,
    CollectorFailed,
    EventsDropped,
    LoadShedding,
    CapacityEviction,
    Encrypted,
    PlatformUnavailable,
    NotConfigured,
    ResourceBound,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisibilityLimitation {
    pub id: String,
    pub component: String,
    pub scope: String,
    pub reason: LimitationReason,
    pub started_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_requirements: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionCategory {
    Mitm,
    Dns,
    Tls,
    Vpn,
    Wireless,
    AttackSurface,
    Intrusion,
    Configuration,
    Exposure,
    Policy,
    Engine,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Active,
    Superseded,
    Expired,
    Invalidated,
    Resolved,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum KnownLimitation {
    Text(String),
    Visibility(VisibilityLimitation),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub schema_version: SchemaVersion,
    pub finding_id: FindingId,
    pub detection_category: DetectionCategory,
    pub detection_id: String,
    pub detection_version: SchemaVersion,
    pub affected_entities: Vec<EntityId>,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub evidence_ids: Vec<EvidenceId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance_chain: Vec<String>,
    pub assumption_ids: Vec<AssumptionId>,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_overridden_by_rule: Option<String>,
    pub evidence_class: EvidenceClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    pub explanation: String,
    pub potential_impact: String,
    pub known_limitations: Vec<KnownLimitation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remediation_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_rule_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_finding_ids: Vec<FindingId>,
    pub status: FindingStatus,
}

impl Finding {
    #[must_use]
    pub fn derive_id(
        detection_id: &str,
        detection_major: u32,
        assertion_key: &ContentHash,
    ) -> FindingId {
        let canonical = format!(
            "{detection_id}\u{1f}{detection_major}\u{1f}{}",
            assertion_key.as_str()
        );
        FindingId::derive(canonical.as_bytes())
    }

    #[must_use]
    pub fn ordering_key(&self) -> (u8, core::cmp::Reverse<Severity>, (crate::BootId, u64), &str) {
        (
            self.evidence_class.display_rank(),
            core::cmp::Reverse(self.severity),
            self.first_seen.ordering_key(),
            self.finding_id.as_str(),
        )
    }
}
