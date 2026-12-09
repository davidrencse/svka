use std::path::PathBuf;

use serde_json::json;
use svka_journal::{
    GENESIS, Journal, JournalError, NameHasher, civil_date, purge, segment_name, verify,
};

const DAY: u64 = 86_400_000;
const START: u64 = 1_765_238_400_000;

fn directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("svka-journal-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    path
}

#[test]
fn dates_and_segment_names() {
    assert_eq!(civil_date(0), (1970, 1, 1));
    assert_eq!(civil_date(951_782_400_000), (2000, 2, 29));
    assert_eq!(civil_date(START), (2025, 12, 9));
    assert_eq!(segment_name(START + DAY - 1), "journal-2025-12-09.jsonl");
    assert_eq!(segment_name(START + DAY), "journal-2025-12-10.jsonl");
}

#[test]
fn entries_chain_across_segments_and_reopen() {
    let path = directory("chain");
    let mut journal = Journal::open(&path).expect("open");
    let first = journal
        .append(START, "finding", json!({"detection_id": "D-ARP-01"}))
        .expect("append");
    assert_eq!(first.previous, GENESIS);
    journal
        .append(START + 1, "finding", json!({"n": 2}))
        .expect("append");
    journal
        .append(START + DAY, "baseline", json!({"n": 3}))
        .expect("append");
    drop(journal);
    let mut reopened = Journal::open(&path).expect("reopen");
    let fourth = reopened
        .append(START + DAY + 5, "finding", json!({"n": 4}))
        .expect("append");
    assert_eq!(fourth.sequence, 3);
    let verified = verify(&path).expect("verify");
    assert_eq!(
        (verified.segments, verified.entries, verified.last_sequence),
        (2, 4, Some(3))
    );
    assert_eq!(verified.last_hash, Some(fourth.hash));
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn tampering_is_detected_and_refused() {
    let path = directory("tamper");
    let mut journal = Journal::open(&path).expect("open");
    for index in 0..3 {
        journal
            .append(START + index, "finding", json!({"n": index}))
            .expect("append");
    }
    let segment = path.join(segment_name(START));
    let text = std::fs::read_to_string(&segment).expect("read");
    std::fs::write(&segment, text.replacen("\"n\":1", "\"n\":9", 1)).expect("write");
    match verify(&path) {
        Err(JournalError::Corrupt { line, .. }) => assert_eq!(line, 2),
        other => panic!("tampering not detected: {other:?}"),
    }
    assert!(Journal::open(&path).is_err());
    let lines: Vec<&str> = text.lines().collect();
    std::fs::write(&segment, format!("{}\n{}\n", lines[0], lines[2])).expect("write");
    assert!(matches!(
        verify(&path),
        Err(JournalError::Corrupt { line: 2, .. })
    ));
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn retention_and_purge() {
    let path = directory("retention");
    let mut journal = Journal::open(&path).expect("open");
    for day in 0..20 {
        journal
            .append(START + day * DAY, "finding", json!({"day": day}))
            .expect("append");
    }
    let removed = journal.prune(START + 19 * DAY, 14).expect("prune");
    assert_eq!(removed.len(), 5);
    assert_eq!(removed[0], "journal-2025-12-09.jsonl");
    let verified = verify(&path).expect("pruned chain still verifies");
    assert_eq!(verified.entries, 15);
    let hasher = NameHasher::load_or_create(&path, || [7; 32]).expect("secret");
    let again = NameHasher::load_or_create(&path, || [9; 32]).expect("secret");
    assert_eq!(hasher.name("Example.COM"), again.name("example.com."));
    assert_ne!(
        hasher.name("example.com"),
        NameHasher::new([9; 32]).name("example.com")
    );
    assert_eq!(hasher.name("example.com").len(), 64);
    assert_eq!(purge(&path).expect("purge"), 16);
    assert_eq!(verify(&path).expect("empty").entries, 0);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn oversized_records_are_refused() {
    let path = directory("large");
    let mut journal = Journal::open(&path).expect("open");
    let large = "x".repeat(2 << 20);
    assert!(matches!(
        journal.append(START, "finding", json!({"blob": large})),
        Err(JournalError::TooLarge(_))
    ));
    let next = journal
        .append(START, "finding", json!({"ok": true}))
        .expect("append after refusal");
    assert_eq!(next.sequence, 0);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_torn_final_line_is_cut_and_reported() {
    let path = directory("torn");
    let mut journal = Journal::open(&path).expect("open");
    journal
        .append(START, "finding", json!({"n": 0}))
        .expect("append");
    journal
        .append(START + 1, "finding", json!({"n": 1}))
        .expect("append");
    drop(journal);
    let segment = path.join(segment_name(START));
    let mut bytes = std::fs::read(&segment).expect("read");
    bytes.extend_from_slice(b"{\"sequence\":2,\"time_unix");
    std::fs::write(&segment, &bytes).expect("write");
    assert!(verify(&path).is_err());
    let mut reopened = Journal::open(&path).expect("reopen repairs the tail");
    assert_eq!(reopened.torn_tail_bytes, 24);
    assert_eq!(
        reopened
            .append(START + 2, "finding", json!({"n": 2}))
            .expect("append")
            .sequence,
        2
    );
    assert_eq!(verify(&path).expect("verify").entries, 3);
    let edited = std::fs::read_to_string(&segment)
        .expect("read")
        .replacen("\"n\":0", "\"n\":5", 1);
    std::fs::write(&segment, edited).expect("write");
    assert!(Journal::open(&path).is_err());
    let _ = std::fs::remove_dir_all(&path);
}
