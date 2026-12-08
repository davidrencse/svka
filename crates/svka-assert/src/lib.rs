use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use svka_model::{Assertion, AssertionId, EvidenceClass, EvidenceId, Timestamp};

pub const MAX_ASSERTIONS: usize = 1_000_000;
pub const MAX_EVIDENCE_PER_ASSERTION: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionError {
    UnknownInputRequiresUnknown,
    InferredInputCannotBeObserved,
    CompromiseCriteriaMissing,
    NoInputs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreError {
    Promotion(PromotionError),
    CapacityReached,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionState {
    Active,
    Superseded,
    Expired,
    Invalidated,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    Added(AssertionId),
    Extended(AssertionId),
    Superseded {
        previous: AssertionId,
        current: AssertionId,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inputs<'a> {
    pub classes: &'a [EvidenceClass],
    pub compromise_criteria_met: bool,
}

pub fn check_promotion(claimed: EvidenceClass, inputs: Inputs<'_>) -> Result<(), PromotionError> {
    if inputs.classes.is_empty() && claimed != EvidenceClass::Unknown {
        return Err(PromotionError::NoInputs);
    }
    if claimed != EvidenceClass::Unknown && inputs.classes.contains(&EvidenceClass::Unknown) {
        return Err(PromotionError::UnknownInputRequiresUnknown);
    }
    if claimed == EvidenceClass::Observed && inputs.classes.contains(&EvidenceClass::Inferred) {
        return Err(PromotionError::InferredInputCannotBeObserved);
    }
    if claimed == EvidenceClass::ConfirmedCompromise && !inputs.compromise_criteria_met {
        return Err(PromotionError::CompromiseCriteriaMissing);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub assertion: Assertion,
    pub state: AssertionState,
    pub evidence_overflow: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionStore {
    entries: Vec<Entry>,
    current: BTreeMap<String, usize>,
}

fn same_claim(left: &Assertion, right: &Assertion) -> bool {
    left.kind == right.kind
        && left.subjects == right.subjects
        && left.objects == right.objects
        && left.evidence_class == right.evidence_class
        && left.confidence == right.confidence
        && left.content == right.content
}

impl AssertionStore {
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    #[must_use]
    pub fn get(&self, id: &AssertionId) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|entry| entry.assertion.assertion_id == *id)
    }

    #[must_use]
    pub fn active(&self) -> Vec<&Assertion> {
        self.entries
            .iter()
            .filter(|entry| entry.state == AssertionState::Active)
            .map(|entry| &entry.assertion)
            .collect()
    }

    pub fn insert(
        &mut self,
        mut assertion: Assertion,
        inputs: Inputs<'_>,
    ) -> Result<InsertOutcome, StoreError> {
        check_promotion(assertion.evidence_class, inputs).map_err(StoreError::Promotion)?;
        let key = assertion.key.as_str().to_owned();
        if let Some(&index) = self.current.get(&key) {
            let existing = &mut self.entries[index];
            if existing.state == AssertionState::Active
                && same_claim(&existing.assertion, &assertion)
            {
                for evidence in assertion.evidence_ids {
                    if existing.assertion.evidence_ids.contains(&evidence) {
                        continue;
                    }
                    if existing.assertion.evidence_ids.len() < MAX_EVIDENCE_PER_ASSERTION {
                        existing.assertion.evidence_ids.push(evidence);
                    } else {
                        existing.evidence_overflow += 1;
                    }
                }
                return Ok(InsertOutcome::Extended(
                    existing.assertion.assertion_id.clone(),
                ));
            }
            if self.entries.len() >= MAX_ASSERTIONS {
                return Err(StoreError::CapacityReached);
            }
            let previous = self.entries[index].assertion.assertion_id.clone();
            if self.entries[index].state == AssertionState::Active {
                self.entries[index].assertion.validity.to = Some(assertion.validity.from);
                self.entries[index].state = AssertionState::Superseded;
            }
            assertion.supersedes = Some(previous.clone());
            let current = assertion.assertion_id.clone();
            self.push(key, assertion);
            return Ok(InsertOutcome::Superseded { previous, current });
        }
        if self.entries.len() >= MAX_ASSERTIONS {
            return Err(StoreError::CapacityReached);
        }
        let id = assertion.assertion_id.clone();
        self.push(key, assertion);
        Ok(InsertOutcome::Added(id))
    }

    fn push(&mut self, key: String, assertion: Assertion) {
        self.current.insert(key, self.entries.len());
        self.entries.push(Entry {
            assertion,
            state: AssertionState::Active,
            evidence_overflow: 0,
        });
    }

    pub fn retract_evidence(&mut self, evidence: &EvidenceId, at: Timestamp) -> Vec<AssertionId> {
        let mut invalidated = Vec::new();
        for entry in &mut self.entries {
            if entry.state == AssertionState::Active
                && entry.assertion.evidence_ids.contains(evidence)
            {
                entry.state = AssertionState::Invalidated;
                entry.assertion.validity.to = Some(at);
                invalidated.push(entry.assertion.assertion_id.clone());
            }
        }
        invalidated
    }

    pub fn expire(&mut self, now: &Timestamp) -> Vec<AssertionId> {
        let mut expired = Vec::new();
        for entry in &mut self.entries {
            if entry.state == AssertionState::Active
                && entry.assertion.validity.to.is_some()
                && !entry.assertion.validity.contains(now)
            {
                entry.state = AssertionState::Expired;
                expired.push(entry.assertion.assertion_id.clone());
            }
        }
        expired
    }

    #[must_use]
    pub fn provenance(&self, id: &AssertionId) -> Vec<AssertionId> {
        let mut chain = Vec::new();
        let mut cursor = Some(id.clone());
        while let Some(current) = cursor {
            if chain.contains(&current) {
                break;
            }
            cursor = self
                .get(&current)
                .and_then(|entry| entry.assertion.supersedes.clone());
            chain.push(current);
        }
        chain
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Map, Value, json};
    use svka_model::{BootId, ContentHash, SourceClock, Validity};

    fn time(ns: u64) -> Timestamp {
        Timestamp {
            boot_id: BootId::derive(b"boot"),
            monotonic_ns: ns,
            realtime_ns: None,
            source_clock: SourceClock::Replay,
            clock_discontinuity: None,
        }
    }

    fn content(value: Value) -> Option<Map<String, Value>> {
        match value {
            Value::Object(map) => Some(map),
            _ => None,
        }
    }

    fn assertion(
        name: &str,
        key: &str,
        class: EvidenceClass,
        evidence: &str,
        at: u64,
    ) -> Assertion {
        Assertion {
            assertion_id: AssertionId::derive(name.as_bytes()),
            kind: "listener_reachable".to_owned(),
            key: ContentHash::of(key.as_bytes()),
            subjects: Vec::new(),
            objects: Vec::new(),
            evidence_class: class,
            confidence: None,
            validity: Validity {
                from: time(at),
                to: None,
            },
            evidence_ids: vec![EvidenceId::derive(evidence.as_bytes())],
            assumption_ids: Vec::new(),
            producer: "test".to_owned(),
            supersedes: None,
            content: content(json!({"open": true})),
        }
    }

    const OBSERVED: Inputs<'static> = Inputs {
        classes: &[EvidenceClass::Observed],
        compromise_criteria_met: false,
    };

    #[test]
    fn promotion_rules_are_enforced() {
        let inferred = Inputs {
            classes: &[EvidenceClass::Inferred],
            compromise_criteria_met: false,
        };
        let unknown = Inputs {
            classes: &[EvidenceClass::Observed, EvidenceClass::Unknown],
            compromise_criteria_met: false,
        };
        let suspected = Inputs {
            classes: &[EvidenceClass::Suspected, EvidenceClass::Suspected],
            compromise_criteria_met: false,
        };
        assert_eq!(
            check_promotion(EvidenceClass::Observed, inferred),
            Err(PromotionError::InferredInputCannotBeObserved)
        );
        assert_eq!(check_promotion(EvidenceClass::Inferred, inferred), Ok(()));
        assert_eq!(
            check_promotion(EvidenceClass::PotentialExposure, unknown),
            Err(PromotionError::UnknownInputRequiresUnknown)
        );
        assert_eq!(check_promotion(EvidenceClass::Unknown, unknown), Ok(()));
        assert_eq!(
            check_promotion(EvidenceClass::ConfirmedCompromise, suspected),
            Err(PromotionError::CompromiseCriteriaMissing)
        );
        assert_eq!(
            check_promotion(
                EvidenceClass::ConfirmedCompromise,
                Inputs {
                    compromise_criteria_met: true,
                    ..suspected
                }
            ),
            Ok(())
        );
        let mut store = AssertionStore::default();
        assert_eq!(
            store.insert(
                assertion("a", "k", EvidenceClass::Observed, "e", 1),
                inferred
            ),
            Err(StoreError::Promotion(
                PromotionError::InferredInputCannotBeObserved
            ))
        );
        assert!(store.is_empty());
    }

    #[test]
    fn identical_claims_extend_evidence_up_to_the_bound() {
        let mut store = AssertionStore::default();
        let first = assertion("a", "k", EvidenceClass::PotentialExposure, "e0", 1);
        let id = first.assertion_id.clone();
        assert_eq!(
            store.insert(first, OBSERVED),
            Ok(InsertOutcome::Added(id.clone()))
        );
        for index in 1..40 {
            let repeat = assertion(
                "b",
                "k",
                EvidenceClass::PotentialExposure,
                &format!("e{index}"),
                2,
            );
            assert_eq!(
                store.insert(repeat, OBSERVED),
                Ok(InsertOutcome::Extended(id.clone()))
            );
        }
        assert_eq!(store.len(), 1);
        let entry = store.get(&id).expect("entry");
        assert_eq!(
            entry.assertion.evidence_ids.len(),
            MAX_EVIDENCE_PER_ASSERTION
        );
        assert_eq!(entry.evidence_overflow, 8);
    }

    #[test]
    fn changed_content_supersedes_without_deleting() {
        let mut store = AssertionStore::default();
        let first = assertion("a", "k", EvidenceClass::PotentialExposure, "e0", 1);
        let first_id = first.assertion_id.clone();
        store.insert(first, OBSERVED).expect("insert");
        let mut changed = assertion("b", "k", EvidenceClass::PotentialExposure, "e1", 5);
        changed.content = content(json!({"open": false}));
        let changed_id = changed.assertion_id.clone();
        assert_eq!(
            store.insert(changed, OBSERVED),
            Ok(InsertOutcome::Superseded {
                previous: first_id.clone(),
                current: changed_id.clone()
            })
        );
        assert_eq!(store.len(), 2);
        let old = store.get(&first_id).expect("old entry");
        assert_eq!(old.state, AssertionState::Superseded);
        assert_eq!(old.assertion.validity.to, Some(time(5)));
        assert_eq!(store.active().len(), 1);
        assert_eq!(store.provenance(&changed_id), vec![changed_id, first_id]);
    }

    #[test]
    fn retraction_invalidates_and_expiry_closes() {
        let mut store = AssertionStore::default();
        let retracted = assertion("a", "k1", EvidenceClass::PotentialExposure, "shared", 1);
        let retracted_id = retracted.assertion_id.clone();
        store.insert(retracted, OBSERVED).expect("insert");
        let mut bounded = assertion("b", "k2", EvidenceClass::Observed, "other", 1);
        bounded.validity.to = Some(time(10));
        let bounded_id = bounded.assertion_id.clone();
        store.insert(bounded, OBSERVED).expect("insert");
        assert_eq!(
            store.retract_evidence(&EvidenceId::derive(b"shared"), time(3)),
            vec![retracted_id.clone()]
        );
        assert_eq!(
            store.get(&retracted_id).expect("entry").state,
            AssertionState::Invalidated
        );
        assert!(store.expire(&time(5)).is_empty());
        assert_eq!(store.expire(&time(10)), vec![bounded_id]);
        assert!(store.active().is_empty());
        assert_eq!(store.len(), 2);
    }
}
