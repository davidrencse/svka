use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use svka_collect_windows::{TrustAnchor, TrustInventory};

use crate::arp::Confidence;

pub const DETECTION_ID: &str = "D-ROOT-01";
pub const RECENT_DAYS: i64 = 90;
pub const WINDOWS_SYSTEM_ROOTS: [&str; 2] = [
    "245c97df7514e7cf2df8be72ae957b9e04741e85",
    "7f88cd7223f3c813818c994614a89c99fa3b5247",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Indicator {
    R1,
    R2,
    R3,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootFinding {
    pub detection_id: String,
    pub sha1: String,
    pub subject: String,
    pub locations: Vec<String>,
    pub indicators: BTreeSet<Indicator>,
    pub confidence: Confidence,
    pub evidence_class: String,
    pub not_before_unix: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootAssessment {
    pub anchors: usize,
    pub distinct_anchors: usize,
    pub microsoft_listed: usize,
    #[serde(default)]
    pub distrusted: usize,
    pub findings: Vec<RootFinding>,
    pub limitations: Vec<String>,
}

#[must_use]
pub fn confidence(indicators: &BTreeSet<Indicator>) -> Option<Confidence> {
    if indicators.is_empty() {
        return None;
    }
    let first = indicators.contains(&Indicator::R1);
    let second = indicators.contains(&Indicator::R2);
    Some(if first && second {
        Confidence::High
    } else if first || second {
        Confidence::Medium
    } else {
        Confidence::Low
    })
}

#[must_use]
pub fn assess(
    inventory: &TrustInventory,
    baseline: Option<&TrustInventory>,
    approved: Option<&BTreeSet<String>>,
    now_unix: i64,
) -> RootAssessment {
    let microsoft: BTreeSet<&str> = inventory
        .microsoft_roots
        .iter()
        .map(String::as_str)
        .chain(WINDOWS_SYSTEM_ROOTS)
        .collect();
    let known: Option<BTreeSet<&str>> = baseline.map(|previous| {
        previous
            .anchors
            .iter()
            .map(|anchor| anchor.sha1.as_str())
            .collect()
    });
    let mut grouped: BTreeMap<&str, Vec<&TrustAnchor>> = BTreeMap::new();
    for anchor in &inventory.anchors {
        grouped
            .entry(anchor.sha1.as_str())
            .or_default()
            .push(anchor);
    }
    let mut limitations = inventory.errors.clone();
    if let Some(error) = &inventory.microsoft_list_error {
        limitations.push(format!("{error}; indicator R1 is not evaluated"));
    }
    if baseline.is_none() {
        limitations.push("no baseline was given; indicator R2 is not evaluated".to_owned());
    }
    let list_available =
        inventory.microsoft_list_error.is_none() && !inventory.microsoft_roots.is_empty();
    let disallowed: BTreeSet<&str> = inventory.disallowed.iter().map(String::as_str).collect();
    let mut findings = Vec::new();
    let mut listed = 0usize;
    let mut distrusted = 0usize;
    for (sha1, anchors) in &grouped {
        if disallowed.contains(sha1) {
            distrusted += 1;
            continue;
        }
        let first = anchors[0];
        let in_microsoft = microsoft.contains(sha1);
        if in_microsoft {
            listed += 1;
        }
        let mut indicators = BTreeSet::new();
        if list_available && !in_microsoft {
            indicators.insert(Indicator::R1);
        }
        if known.as_ref().is_some_and(|known| !known.contains(sha1)) {
            indicators.insert(Indicator::R2);
        }
        if !first.name_constrained
            && now_unix.saturating_sub(first.not_before_unix) <= RECENT_DAYS * 86_400
        {
            indicators.insert(Indicator::R3);
        }
        let violation = approved.is_some_and(|approved| !in_microsoft && !approved.contains(*sha1));
        let Some(level) = confidence(&indicators) else {
            continue;
        };
        if !violation && approved.is_some_and(|approved| approved.contains(*sha1)) {
            continue;
        }
        let mut locations: Vec<String> = anchors
            .iter()
            .map(|anchor| format!("{} {}", anchor.location, anchor.store))
            .collect();
        locations.sort();
        locations.dedup();
        findings.push(RootFinding {
            detection_id: DETECTION_ID.to_owned(),
            sha1: (*sha1).to_owned(),
            subject: first.subject.clone(),
            locations,
            indicators,
            confidence: level,
            evidence_class: if violation {
                "confirmed_violation"
            } else {
                "suspected"
            }
            .to_owned(),
            not_before_unix: first.not_before_unix,
        });
    }
    findings.sort_by(|left, right| {
        right
            .confidence
            .cmp(&left.confidence)
            .then(left.sha1.cmp(&right.sha1))
    });
    RootAssessment {
        anchors: inventory.anchors.len(),
        distinct_anchors: grouped.len(),
        microsoft_listed: listed,
        distrusted,
        findings,
        limitations,
    }
}
