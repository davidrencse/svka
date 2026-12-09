use std::collections::BTreeSet;

use svka_analyze::arp::Confidence;
use svka_analyze::roots::{Indicator, assess, confidence};
use svka_collect_windows::{TrustAnchor, TrustInventory, filetime_to_unix};

const NOW: i64 = 1_800_000_000;

fn anchor(
    sha1: &str,
    location: &str,
    store: &str,
    not_before_unix: i64,
    name_constrained: bool,
) -> TrustAnchor {
    TrustAnchor {
        location: location.to_owned(),
        store: store.to_owned(),
        sha1: sha1.to_owned(),
        sha256: String::new(),
        subject: format!("CN={sha1}"),
        issuer: format!("CN={sha1}"),
        not_before_unix,
        not_after_unix: not_before_unix + 10 * 365 * 86_400,
        self_issued: true,
        name_constrained,
    }
}

fn inventory(anchors: Vec<TrustAnchor>) -> TrustInventory {
    TrustInventory {
        anchors,
        microsoft_roots: vec!["aa".to_owned(), "bb".to_owned()],
        microsoft_list_error: None,
        disallowed: Vec::new(),
        errors: Vec::new(),
    }
}

#[test]
fn s_tls_root_01_an_unlisted_root_added_since_the_baseline_is_high() {
    let before = inventory(vec![anchor(
        "aa",
        "local_machine",
        "Root",
        1_000_000_000,
        false,
    )]);
    let after = inventory(vec![
        anchor("aa", "local_machine", "Root", 1_000_000_000, false),
        anchor("bb", "local_machine", "AuthRoot", NOW - 86_400, false),
        anchor("ee", "local_machine", "Root", NOW - 3_600, false),
        anchor("ee", "current_user", "Root", NOW - 3_600, false),
    ]);
    let report = assess(&after, Some(&before), None, NOW);
    assert_eq!(report.distinct_anchors, 3);
    assert_eq!(report.microsoft_listed, 2);
    let evil = report
        .findings
        .iter()
        .find(|finding| finding.sha1 == "ee")
        .expect("finding");
    assert_eq!(
        evil.indicators,
        BTreeSet::from([Indicator::R1, Indicator::R2, Indicator::R3])
    );
    assert_eq!(evil.confidence, Confidence::High);
    assert_eq!(
        evil.locations,
        vec![
            "current_user Root".to_owned(),
            "local_machine Root".to_owned()
        ]
    );
    let on_demand = report
        .findings
        .iter()
        .find(|finding| finding.sha1 == "bb")
        .expect("on demand root");
    assert_eq!(
        on_demand.indicators,
        BTreeSet::from([Indicator::R2, Indicator::R3])
    );
    assert_eq!(on_demand.confidence, Confidence::Medium);
    assert!(report.limitations.is_empty());
}

#[test]
fn approved_enterprise_roots_and_missing_inputs() {
    let current = inventory(vec![anchor(
        "cc",
        "group_policy",
        "Root",
        1_000_000_000,
        false,
    )]);
    let approved = BTreeSet::from(["cc".to_owned()]);
    assert!(
        assess(&current, Some(&current), Some(&approved), NOW)
            .findings
            .is_empty()
    );
    let other = BTreeSet::from(["dd".to_owned()]);
    let report = assess(&current, Some(&current), Some(&other), NOW);
    assert_eq!(report.findings[0].evidence_class, "confirmed_violation");
    let mut unlisted = current.clone();
    unlisted.microsoft_roots.clear();
    unlisted.microsoft_list_error =
        Some("the cached Microsoft root list could not be read (error 2)".to_owned());
    let report = assess(&unlisted, None, None, NOW);
    assert!(report.findings.is_empty());
    assert_eq!(report.limitations.len(), 2);
    let constrained = inventory(vec![anchor("ff", "local_machine", "Root", NOW, true)]);
    let report = assess(&constrained, Some(&constrained), None, NOW);
    assert_eq!(
        report.findings[0].indicators,
        BTreeSet::from([Indicator::R1])
    );
}

#[test]
fn confidence_and_time_helpers() {
    let set = |items: &[Indicator]| items.iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(confidence(&set(&[Indicator::R3])), Some(Confidence::Low));
    assert_eq!(confidence(&set(&[Indicator::R2])), Some(Confidence::Medium));
    assert_eq!(
        confidence(&set(&[Indicator::R1, Indicator::R2])),
        Some(Confidence::High)
    );
    assert_eq!(confidence(&set(&[])), None);
    assert_eq!(filetime_to_unix(0xd53e_8000, 0x019d_b1de), 0);
    assert_eq!(filetime_to_unix(0, 0), 0);
}

#[test]
fn legacy_windows_system_roots_count_as_listed() {
    let current = inventory(vec![anchor(
        svka_analyze::roots::WINDOWS_SYSTEM_ROOTS[0],
        "local_machine",
        "Root",
        1_000_000_000,
        false,
    )]);
    let report = assess(&current, Some(&current), None, NOW);
    assert!(report.findings.is_empty());
    assert_eq!(report.microsoft_listed, 1);
}

#[test]
fn roots_in_the_disallowed_store_are_distrusted_not_reported() {
    let mut current = inventory(vec![anchor("ee", "local_machine", "Root", NOW, false)]);
    current.disallowed = vec!["ee".to_owned()];
    let report = assess(&current, None, None, NOW);
    assert!(report.findings.is_empty());
    assert_eq!(report.distrusted, 1);
}
