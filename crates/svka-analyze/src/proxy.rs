use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const DETECTION_ID: &str = "D-PROXY-01";
const MAX_EVIDENCE: usize = 64;
const FIELDS: [&str; 4] = [
    "winhttp_proxy",
    "user_proxy",
    "user_auto_config_url",
    "user_auto_detect",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyChange {
    pub setting: String,
    pub before: String,
    pub after: String,
    pub at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyFinding {
    pub detection_id: String,
    pub evidence_class: String,
    pub changes: Vec<ProxyChange>,
}

fn setting(fields: &Map<String, Value>, name: &str) -> String {
    match fields.get(name) {
        Some(Value::String(text)) => text.trim().to_owned(),
        Some(Value::Bool(true)) => "enabled".to_owned(),
        _ => String::new(),
    }
}

#[derive(Default)]
pub struct ProxyWatch {
    approved: Option<BTreeSet<String>>,
    current: Option<Vec<String>>,
    changes: Vec<ProxyChange>,
}

impl ProxyWatch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn approve(&mut self, proxy: &str) {
        self.approved
            .get_or_insert_with(BTreeSet::new)
            .insert(proxy.trim().to_ascii_lowercase());
    }

    fn is_approved(&self, value: &str) -> bool {
        value.is_empty()
            || self.approved.as_ref().is_some_and(|approved| {
                value
                    .split(';')
                    .map(|part| {
                        let part = part.trim();
                        part.split_once('=').map_or(part, |(_, target)| target)
                    })
                    .filter(|part| !part.is_empty())
                    .all(|part| approved.contains(&part.to_ascii_lowercase()))
            })
    }

    pub fn observe(&mut self, fields: &Map<String, Value>, at_ms: u64) -> Vec<ProxyChange> {
        let values: Vec<String> = FIELDS.iter().map(|name| setting(fields, name)).collect();
        let mut raised = Vec::new();
        match &self.current {
            None => {
                if self.approved.is_some() {
                    for (name, value) in FIELDS.iter().zip(&values) {
                        if *name != "user_auto_detect" && !self.is_approved(value) {
                            raised.push(ProxyChange {
                                setting: (*name).to_owned(),
                                before: String::new(),
                                after: value.clone(),
                                at_ms,
                            });
                        }
                    }
                }
            }
            Some(previous) => {
                for ((name, before), after) in FIELDS.iter().zip(previous).zip(&values) {
                    if before == after || after.is_empty() {
                        continue;
                    }
                    let approved = *name != "user_auto_detect"
                        && self.approved.is_some()
                        && self.is_approved(after);
                    if !approved {
                        raised.push(ProxyChange {
                            setting: (*name).to_owned(),
                            before: before.clone(),
                            after: after.clone(),
                            at_ms,
                        });
                    }
                }
            }
        }
        self.current = Some(values);
        for change in &raised {
            if self.changes.len() >= MAX_EVIDENCE {
                self.changes.remove(0);
            }
            self.changes.push(change.clone());
        }
        raised
    }

    #[must_use]
    pub fn findings(&self) -> Vec<ProxyFinding> {
        if self.changes.is_empty() {
            return Vec::new();
        }
        vec![ProxyFinding {
            detection_id: DETECTION_ID.to_owned(),
            evidence_class: "suspected".to_owned(),
            changes: self.changes.clone(),
        }]
    }
}
