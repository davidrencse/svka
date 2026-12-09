use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use svka_analyze::mitm::MitmEngine;
use svka_daemon::parse;
use svka_daemon::record::{FindingJournal, sanitize};
use svka_journal::{NameHasher, verify, visit};

const NOW: u64 = 1_765_238_400_000;

fn directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("svkad-journal-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    path
}

fn records(path: &Path) -> Vec<Value> {
    let mut out = Vec::new();
    visit(path, |entry| out.push(entry.record.clone())).expect("visit");
    out
}

#[test]
fn findings_are_journaled_once_with_names_hashed() {
    let path = directory("findings");
    let mut engine = MitmEngine::default();
    engine.dns.observe_answer(
        "www.example.com",
        &[IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))],
        5,
    );
    let mut journal = FindingJournal::open(&path, None).expect("open");
    journal.record(&engine.report(), NOW);
    engine.dns.observe_answer(
        "www.example.com",
        &[IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))],
        9,
    );
    journal.record(&engine.report(), NOW + 500);
    journal.record(&engine.report(), NOW + 2_000);
    assert_eq!(journal.health.written, 1);
    assert_eq!(journal.health.retention_days, 14);
    drop(journal);
    let text: String = std::fs::read_dir(&path)
        .expect("dir")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".jsonl"))
        .map(|entry| std::fs::read_to_string(entry.path()).expect("read"))
        .collect();
    assert!(
        !text.contains("example"),
        "a cleartext name reached the journal"
    );
    let stored = records(&path);
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0]["category"], "dns");
    assert!(
        stored[0]["finding"]["name"]
            .as_str()
            .is_some_and(|name| name.starts_with("hmac:"))
    );
    let mut reopened = FindingJournal::open(&path, Some(30)).expect("reopen");
    assert_eq!(reopened.health.entries_at_open, 1);
    reopened.record(&engine.report(), NOW + 10_000);
    assert_eq!(reopened.health.written, 0);
    engine.dns.observe_answer(
        "login.example.net",
        &[IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9))],
        20,
    );
    reopened.record(&engine.report(), NOW + 20_000);
    assert_eq!(reopened.health.written, 1);
    assert_eq!(verify(&path).expect("verify").entries, 2);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn a_corrupt_journal_is_refused() {
    let path = directory("corrupt");
    std::fs::create_dir_all(&path).expect("dir");
    std::fs::write(path.join("journal-2025-12-09.jsonl"), "{\"sequence\":0}\n").expect("write");
    assert!(FindingJournal::open(&path, None).is_err());
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn sanitize_hashes_names_and_drops_details() {
    let hasher = NameHasher::new([1; 32]);
    let mut value = json!({"name": "A.example", "detail": "A.example answered", "evidence": [{"name": "a.example.", "before": "", "after": "http://proxy.example:8080"}]});
    sanitize(&mut value, &hasher);
    assert_eq!(value["name"], format!("hmac:{}", hasher.name("a.example")));
    assert_eq!(value["evidence"][0]["name"], value["name"]);
    assert!(value.get("detail").is_none());
    assert_eq!(value["evidence"][0]["before"], "");
    assert!(
        value["evidence"][0]["after"]
            .as_str()
            .is_some_and(|text| text.starts_with("hmac:"))
    );
}

#[test]
fn journal_arguments() {
    let absolute = if cfg!(windows) {
        r"C:\ProgramData\svka\journal"
    } else {
        "/var/lib/svka/journal"
    };
    let parsed = parse(&[
        "console".into(),
        "--journal".into(),
        absolute.into(),
        "--retention-days".into(),
        "30".into(),
    ])
    .expect("parse");
    assert_eq!(parsed.journal.as_deref(), Some(absolute));
    assert_eq!(parsed.retention_days, Some(30));
    assert!(parse(&["console".into(), "--journal".into(), "relative".into()]).is_err());
    assert!(parse(&["console".into(), "--retention-days".into(), "0".into()]).is_err());
}

#[test]
fn service_sids_match_windows() {
    assert_eq!(
        svka_daemon::service_sid("TrustedInstaller"),
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
    );
    assert!(
        svka_daemon::journal_sddl("svkad")
            .starts_with("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;S-1-5-80-")
    );
}
