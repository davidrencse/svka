use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::ids::{AssumptionId, ContentHash, EvidenceId, FindingId, SchemaVersion};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CounterexampleKind {
    ObservedFlow,
    SynthesizedHeader,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceStep {
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched: Option<String>,
    pub outcome: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counterexample {
    pub kind: CounterexampleKind,
    pub witness: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_state: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trace: Vec<TraceStep>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_ids: Vec<EvidenceId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmodeled_constructs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_header_classes: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationOutcome {
    Holds,
    Violated,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownReason {
    UnmodeledConstruct,
    ResourceBound,
    Timeout,
    MissingSnapshotData,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationBackend {
    BddAtomicPredicates,
    SmtZ3,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationResult {
    pub property_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_rule_id: Option<String>,
    pub model_id: String,
    pub model_version: SchemaVersion,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<ContentHash>,
    pub result: VerificationOutcome,
    pub coverage: Coverage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_reason: Option<UnknownReason>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub counterexamples: Vec<Counterexample>,
    pub assumption_ids: Vec<AssumptionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<VerificationBackend>,
    pub duration_ms: u64,
}

impl VerificationResult {
    #[must_use]
    pub fn is_formal_proof(&self) -> bool {
        self.result == VerificationOutcome::Holds && self.coverage.complete
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RequiresAuthorization;

impl Serialize for RequiresAuthorization {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bool(true)
    }
}

impl<'de> Deserialize<'de> for RequiresAuthorization {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if bool::deserialize(deserializer)? {
            Ok(Self)
        } else {
            Err(de::Error::custom(
                "remediation proposals always require authorization",
            ))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemediationProposal {
    pub proposal_id: String,
    pub finding_ids: Vec<FindingId>,
    pub reason: String,
    pub expected_improvement: String,
    pub affected_configuration: Vec<String>,
    pub side_effects: Vec<String>,
    pub change: Map<String, Value>,
    pub verification: Vec<VerificationResult>,
    pub rollback: Map<String, Value>,
    pub requires_authorization: RequiresAuthorization,
}
