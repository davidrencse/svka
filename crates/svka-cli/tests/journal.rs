use std::process::Command;

use serde_json::{Value, json};
use svka_journal::{Journal, segment_name};

const START: u64 = 1_765_238_400_000;

fn svka(arguments: &[&str]) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_svka"))
        .args(arguments)
        .output()
        .expect("run svka");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

#[test]
fn verify_detects_an_edit_and_purge_removes_everything() {
    let path = std::env::temp_dir().join(format!("svka-cli-journal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    let mut journal = Journal::open(&path).expect("open");
    for index in 0..3 {
        journal
            .append(START + index, "finding", json!({"n": index}))
            .expect("append");
    }
    std::fs::write(path.join("secret"), [3u8; 32]).expect("secret");
    let directory = path.to_string_lossy().into_owned();
    let (code, out) = svka(&["journal", "verify", &directory, "--json"]);
    assert_eq!(code, 0);
    let verified: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(verified["entries"], 3);
    let segment = path.join(segment_name(START));
    let text = std::fs::read_to_string(&segment).expect("read");
    std::fs::write(&segment, text.replacen("\"n\":2", "\"n\":7", 1)).expect("write");
    assert_eq!(svka(&["journal", "verify", &directory]).0, 65);
    let (code, out) = svka(&["journal", "purge", &directory]);
    assert_eq!(code, 0);
    assert!(out.contains("removed 2"), "{out}");
    assert_eq!(std::fs::read_dir(&path).expect("dir").count(), 0);
    assert_eq!(svka(&["journal", "verify"]).0, 64);
    let _ = std::fs::remove_dir_all(&path);
}
